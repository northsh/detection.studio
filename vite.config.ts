import type {} from "vite-ssg/node";
import { sentryVitePlugin } from "@sentry/vite-plugin";
import { defineConfig, type UserConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import svgLoader from "vite-svg-loader";
import path from "path";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { execSync } from "node:child_process";

import sigmaRepoPlugin from "./src/lib/plugins/sigmaRepoPlugin.ts";
import docsMarkdownPlugin from "./src/lib/plugins/docsMarkdownPlugin.ts";
import docsOgPlugin from "./src/lib/plugins/docsOgPlugin.ts";
import docsGitPlugin from "./src/lib/plugins/docsGitPlugin.ts";
import { dropWorkerPreloads, writeNotFoundPage, writeSiteFiles } from "./src/lib/plugins/siteFiles.ts";
import { writeServiceWorker } from "./src/lib/plugins/offline.ts";
import { labsFiguresPlugin } from "./src/lib/plugins/labsFiguresPlugin.ts";
import { recordedEventsPlugin } from "./src/lib/plugins/recordedEventsPlugin.ts";
import { transformHtmlTemplate } from "@unhead/vue/server";
import tailwindcss from "@tailwindcss/vite";
import Markdown from "unplugin-vue-markdown/vite";
import anchor from "markdown-it-anchor";
import type { PluginWithOptions } from "markdown-exit";
import { expandLogs } from "./src/docs/logsToCollect.ts";
import { expandRecordings } from "./src/docs/recordings.ts";
import { expandLabsFigures } from "./src/docs/labsFigures.ts";
import { createDocsHighlighter, docsFrontmatterPlugin, docsMarkdown, slugify, tocScript } from "./src/docs/markdown.ts";

const highlighter = await createDocsHighlighter();

// The site is served from the domain root in production. Pull request
// previews on GitHub Pages live under a subpath, so the deploy workflow sets
// VITE_BASE (for example /detection.studio/pr-12/).
const base = process.env.VITE_BASE || "/";

// A short hash of the lab guest's saved state (public/lab/vm, built by lab/vm/build.sh): see `rev` in src/lib/lab/vm.ts
const labState = path.resolve(import.meta.dirname, "public/lab/vm/state.bin.zst");
const labVmRev = existsSync(labState) ? createHash("sha256").update(readFileSync(labState)).digest("hex").slice(0, 12) : "";

// The commit a build was made from. Files fetched by a fixed name (the rule index, the changelogs, the lab's rule
// pack) carry it as ?v=, so a browser that cached the last build's copy asks again after a deploy.
function buildRev(): string {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA.slice(0, 12);
  try {
    return execSync("git rev-parse --short=12 HEAD", { cwd: import.meta.dirname, stdio: ["ignore", "pipe", "ignore"] })
      .toString()
      .trim();
  } catch {
    return String(Date.now());
  }
}

export default defineConfig({
  define: {
    __LAB_VM_REV__: JSON.stringify(labVmRev),
    __BUILD_REV__: JSON.stringify(buildRev()),
    __PYODIDE_VERSION__: JSON.stringify(JSON.parse(readFileSync("node_modules/pyodide/package.json", "utf8")).version),
  },
  plugins: [
    vue({ include: [/\.vue$/, /\.md$/] }),
    // Docs pages: markdown compiled to Vue components (see src/docs/markdown.ts)
    Markdown({
      headEnabled: false,
      transforms: { before: (markdown) => expandLabsFigures(expandRecordings(expandLogs(markdown))), extraScripts: (_frontmatter, id) => [tocScript(id)] },
      wrapperClasses: "docs-prose",
      markdownItOptions: { html: true, linkify: true, typographer: true },
      markdownItSetup(md) {
        // markdown-it-anchor is typed for markdown-it; markdown-exit is API-compatible
        md.use(anchor as unknown as PluginWithOptions, { level: [2, 3], slugify });
        docsMarkdown(md, highlighter, base);
      },
    }),
    docsFrontmatterPlugin(path.resolve(import.meta.dirname, "src/docs/pages")),
    // Page dates from git history, and the app release notes, as virtual modules
    docsGitPlugin(path.resolve(import.meta.dirname, "src/docs/pages"), path.resolve(import.meta.dirname, "public/changelogs")),
    // Markdown copies of each page, llms.txt and llms-full.txt
    docsMarkdownPlugin({ pagesDir: path.resolve(import.meta.dirname, "src/docs/pages"), navFile: path.resolve(import.meta.dirname, "src/docs/nav.ts") }),
    // A social preview image per docs page
    docsOgPlugin({
      pagesDir: path.resolve(import.meta.dirname, "src/docs/pages"),
      navFile: path.resolve(import.meta.dirname, "src/docs/nav.ts"),
      ruleIndex: path.resolve(import.meta.dirname, "public/sigma-rules-index.json"),
      // Kept between CI runs by actions/cache (deploy.yml)
      cacheDir: path.resolve(import.meta.dirname, "node_modules/.cache/docs-og"),
    }),
    // Labs' recorded events by log, for the Studio's Data pane
    labsFiguresPlugin(),
    recordedEventsPlugin(path.resolve(import.meta.dirname, "public/labs/techniques")),
    tailwindcss(),
    sigmaRepoPlugin(),
    svgLoader(),
    // Source maps go to Sentry from local builds, and from CI when it has a
    // SENTRY_AUTH_TOKEN; CI then deletes them so they are not deployed.
    (!process.env.CI || !!process.env.SENTRY_AUTH_TOKEN) &&
      sentryVitePlugin({
        org: "northsh",
        project: "detection-studio",
        telemetry: false,
        sourcemaps: process.env.CI ? { filesToDeleteAfterUpload: ["./dist/**/*.map"] } : undefined,
      }),
  ],
  base,
  root: "./",
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },
  server: {
    watch: {
      ignored: ["**/.sigma-repo/**", "**/.rule-sources/**"],
    },
  },
  optimizeDeps: {
    exclude: ["pyodide", "@sqlite.org/sqlite-wasm"],
    include: ["flexsearch", "fflate"],
  },
  assetsInclude: ["**/*.wasm"],
  worker: {
    format: "es", // Use ES module format for workers (required for Vite 7/Rollup)
  },
  build: {
    sourcemap: true,
  },
  ssgOptions: {
    script: "async",
    formatting: "minify",
    dirStyle: "nested",
    mock: true,
    // The app uses unhead v3 and vite-ssg renders with v2, so apply the page's head here
    onPageRendered: async (_route, html, ctx) => dropWorkerPreloads(ctx.head ? await transformHtmlTemplate(ctx.head as never, html) : html),
    onFinished: async () => {
      // sitemap.xml and robots.txt
      await writeSiteFiles("dist", "src/docs/pages", base);
      // 404.html: the docs page served for a missing path, at the storage zone's root
      await writeNotFoundPage("dist");
      // sw.js: the Studio without a connection
      await writeServiceWorker("dist");
    },
  },
}) as UserConfig;
