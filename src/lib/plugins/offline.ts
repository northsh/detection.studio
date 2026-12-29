/**
 * Writes /sw.js into the build output (vite-ssg onFinished): finds the files
 * the Studio needs without a connection, and builds src/offline/sw.ts with
 * the list in it. A build with other files gives another sw.js, which is how
 * browsers notice an update.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { build } from "vite";
import type { OfflineManifest } from "../../offline/manifest.ts";

const PAGES = ["", "settings"];
/** Not worth storing: the lab's Linux guest needs 234 MB of its own files, Sentry needs a connection, and few readers open an EVTX file */
const LEFT_OUT = /^(?:v86|libv86|xterm|LabPanel|sentryLazy|evtx|evtxWorker|evtx_wasm_bg)-/;
/** Asked for by a fixed name */
const NAMED = ["site.webmanifest", "favicon.ico", "images/logomark_light_64.webp", "images/logomark_dark_64.webp", "images/favicon/favicon-196x196.png"];
/** Without one of these the Studio does not work, so a build where the search misses one must fail */
const REQUIRED = [/^app-.*\.js$/, /^Studio-.*\.js$/, /^Settings-.*\.js$/, /^worker-.*\.js$/, /^rsigmaWorker-.*\.js$/, /^rsigma_wasm_bg-.*\.wasm$/];

/**
 * Every built file the pages can ask for. Found by reading the files for the
 * names of others, because workers and WASM are not in Vite's module graph.
 */
export function studioFiles(outDir: string): { entry: string; files: string[] } {
  const dir = path.join(outDir, "assets");
  const all = new Set(readdirSync(dir).filter((f) => !f.endsWith(".map")));
  const named = (text: string) => (text.match(/[\w.-]+\.(?:m?js|css|wasm|woff2|webp|png|svg|jpg|json)\b/g) ?? []).filter((f) => all.has(f));
  const page = PAGES.map((p) => readFileSync(path.join(outDir, p, "index.html"), "utf8")).join("\n");
  const entry = named(page).find((f) => /^app-.*\.js$/.test(f));
  if (!entry) throw new Error("offline: the page names no app-*.js entry");

  const found = new Set<string>();
  const queue = named(page).concat([...all].filter((f) => /^(?:Studio|Settings)-[\w-]+\.(?:js|css)$/.test(f)));
  for (let file = queue.pop(); file; file = queue.pop()) {
    if (found.has(file) || LEFT_OUT.test(file)) continue;
    const text = /\.(?:m?js|css)$/.test(file) ? readFileSync(path.join(dir, file), "utf8") : "";
    // The converter for a page without workers, which no browser uses: the worker holds the same code
    if (file.startsWith("chunk-") && text.includes("loadPyodide")) continue;
    found.add(file);
    // The entry names every route of the site, so only what it cannot start without counts
    queue.push(...(file === entry ? [...text.matchAll(/(?:from|import)\s*["']\.\/([^"']+)["']/g)].map((m) => m[1]).filter((f) => all.has(f)) : named(text)));
  }
  for (const need of REQUIRED) if (![...found].some((f) => need.test(f))) throw new Error(`offline: no file matches ${need}`);
  return {
    entry,
    files: [...[...found].sort().map((f) => `assets/${f}`), ...NAMED.filter((f) => existsSync(path.join(outDir, f)))],
  };
}

export async function writeServiceWorker(outDir: string) {
  const { entry, files } = studioFiles(outDir);
  const hash = createHash("sha256");
  for (const f of files) hash.update(f).update(f.startsWith("assets/") ? "" : readFileSync(path.join(outDir, f)));
  for (const p of PAGES) hash.update(readFileSync(path.join(outDir, p, "index.html")));
  // To take offline support away from everybody who has it, ship a build with OFFLINE=off
  const manifest: OfflineManifest = {
    rev: hash.digest("hex").slice(0, 12),
    entry,
    pages: PAGES,
    files,
    ...(process.env.OFFLINE === "off" && { disabled: true }),
  };
  await build({
    configFile: false,
    logLevel: "warn",
    publicDir: false,
    define: { __OFFLINE__: JSON.stringify(manifest) },
    build: {
      outDir,
      emptyOutDir: false,
      sourcemap: false,
      lib: { entry: path.resolve(import.meta.dirname, "../../offline/sw.ts"), formats: ["iife"], name: "sw", fileName: () => "sw.js" },
    },
  });
}
