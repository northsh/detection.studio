// Writes sitemap.xml and robots.txt into the build output (vite-ssg onFinished)
import path from "path";
import { copyFile, readdir, writeFile } from "fs/promises";
import { buildRobots, buildSitemap, sitemapPaths, SITE_ORIGIN } from "../sitemap.ts";

/** Bunny's storage zone serves this file for a missing path, with the 404 status and the original address in the browser. */
export async function writeNotFoundPage(outDir = "dist") {
  await copyFile(path.join(outDir, "404", "index.html"), path.join(outDir, "404.html"));
}

export async function writeSiteFiles(outDir = "dist", pagesDir = "src/docs/pages", base = "/", origin = SITE_ORIGIN) {
  const files = (await readdir(pagesDir, { recursive: true })).map(String);
  await writeFile(path.join(outDir, "sitemap.xml"), buildSitemap(sitemapPaths(files), origin, base));
  await writeFile(path.join(outDir, "robots.txt"), buildRobots(origin, base));
}

/**
 * Take web worker files out of a page's modulepreload links. vite-ssg preloads every asset its components
 * name, so each page with a live block fetched the converter's worker (642 KB gzipped, mostly Python wheels)
 * before the first paint, though it only starts once a live block scrolls near.
 */
export function dropWorkerPreloads(html: string): string {
  return html.replace(/<link\b[^>]*>/g, (tag) => (/\bmodulepreload\b/.test(tag) && /\/[\w.]*worker-[\w-]+\.js\b/i.test(tag) ? "" : tag));
}
