/**
 * Markdown copies of the docs (see lib/docsMarkdownExport.ts): writes
 * docs/<path>.md for every page, llms.txt and llms-full.txt into the client
 * build, and serves the same paths from the dev server.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import type { Plugin } from "vite";
import { parse as parseYaml } from "yaml";
import { expandLogs } from "../../docs/logsToCollect.ts";
import { expandLabsFigures } from "../../docs/labsFigures.ts";
import { expandRecordings } from "../../docs/recordings.ts";
import {
  buildLlmsFull,
  buildLlmsTxt,
  docsPathOf,
  expandCards,
  markdownUrl,
  pageMarkdown,
  parseNavSource,
  stripFrontmatter,
  type ExportPage,
} from "../docsMarkdownExport.ts";

/** Every page under `pagesDir`, read from disk. */
export function readExportPages(pagesDir: string): ExportPage[] {
  const pages: ExportPage[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".md")) {
        const source = readFileSync(full, "utf8");
        const fm = source.match(/^---\r?\n([\s\S]*?)\r?\n---/);
        const data = (fm ? parseYaml(fm[1]) : {}) as { title?: string; description?: string };
        const path = docsPathOf(relative(pagesDir, full).split(sep).join("/"));
        pages.push({
          path,
          title: data.title ?? path,
          description: data.description,
          body: expandLabsFigures(expandRecordings(expandLogs(stripFrontmatter(source)))),
        });
      }
    }
  };
  walk(pagesDir);
  const titles = new Map(pages.map((p) => [p.path, p.title]));
  return pages.map((p) => ({ ...p, body: expandCards(p.body, titles) }));
}

/**
 * The files to publish, keyed by their path under the site root without a
 * leading slash ("docs/ci.md", "llms.txt").
 */
export function generateDocsMarkdown(pagesDir: string, navFile: string, origin?: string): Map<string, string> {
  const pages = readExportPages(pagesDir);
  const nav = parseNavSource(readFileSync(navFile, "utf8"));
  const files = new Map<string, string>();
  for (const page of pages) files.set(markdownUrl(page.path).slice(1), pageMarkdown(page, origin));
  files.set("llms.txt", buildLlmsTxt(pages, nav, origin));
  files.set("llms-full.txt", buildLlmsFull(pages, nav, origin));
  return files;
}

export default function docsMarkdownPlugin(options: { pagesDir?: string; navFile?: string; origin?: string } = {}): Plugin {
  const pagesDir = resolve(options.pagesDir ?? "src/docs/pages");
  const navFile = resolve(options.navFile ?? "src/docs/nav.ts");
  let ssr = false;
  return {
    name: "docs-markdown",
    configResolved(config) {
      ssr = !!config.build.ssr;
    },
    generateBundle() {
      // vite-ssg builds twice; only the client build is published
      if (ssr) return;
      for (const [fileName, source] of generateDocsMarkdown(pagesDir, navFile, options.origin)) {
        this.emitFile({ type: "asset", fileName, source });
      }
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const base = server.config.base.replace(/\/$/, "");
        const url = (req.url ?? "").split("?")[0];
        if (!url.startsWith(base + "/")) return next();
        const key = decodeURIComponent(url.slice(base.length + 1));
        if (key !== "llms.txt" && key !== "llms-full.txt" && !(key.startsWith("docs") && key.endsWith(".md"))) return next();
        const body = generateDocsMarkdown(pagesDir, navFile, options.origin).get(key);
        if (body === undefined) return next();
        // As production serves them (scripts/bunny-edge-rules.mjs): text/plain shows inline in every browser
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.end(body);
      });
    },
  };
}
