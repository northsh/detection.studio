// Writes sitemap.xml and robots.txt into the build output (vite-ssg onFinished)
import path from "path";
import { readdir, writeFile } from "fs/promises";
import { buildRobots, buildSitemap, sitemapPaths, SITE_ORIGIN } from "../sitemap.ts";

export async function writeSiteFiles(outDir = "dist", pagesDir = "src/docs/pages", base = "/", origin = SITE_ORIGIN) {
  const files = (await readdir(pagesDir, { recursive: true })).map(String);
  await writeFile(path.join(outDir, "sitemap.xml"), buildSitemap(sitemapPaths(files), origin, base));
  await writeFile(path.join(outDir, "robots.txt"), buildRobots(origin, base));
}
