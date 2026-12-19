/**
 * sitemap.xml and robots.txt for the prerendered site. Pure functions: the
 * build (vite.config.ts, ssgOptions.onFinished) reads the page files and
 * writes the output with src/lib/plugins/siteFiles.ts.
 */

export const SITE_ORIGIN = "https://detection.studio";

/** "splunk/index.md" → "/docs/splunk"; "index.md" → "/docs". Same rule as PAGES in src/docs/nav.ts. */
export function docsUrlForFile(file: string): string {
  const path = file
    .replace(/\\/g, "/")
    .replace(/^\.?\/?(pages\/)?/, "")
    .replace(/\.md$/, "")
    .replace(/(^|\/)index$/, "");
  return path ? `/docs/${path}` : "/docs";
}

const escapeXml = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");

/** Absolute URL for a site path, under the build's base ("/" in production). */
export function absoluteUrl(path: string, origin = SITE_ORIGIN, base = "/"): string {
  const b = base.replace(/\/$/, "");
  return `${origin.replace(/\/$/, "")}${b}${path === "/" ? "/" : path}`;
}

/** One <url> per path, sorted and deduplicated. No lastmod: the build has no reliable per-page date. */
export function buildSitemap(paths: string[], origin = SITE_ORIGIN, base = "/"): string {
  const urls = [...new Set(paths)].sort().map((p) => `  <url><loc>${escapeXml(absoluteUrl(p, origin, base))}</loc></url>`);
  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`,
    ...urls,
    `</urlset>`,
    ``,
  ].join("\n");
}

export function buildRobots(origin = SITE_ORIGIN, base = "/"): string {
  return `User-agent: *\nAllow: /\n\nSitemap: ${absoluteUrl("/sitemap.xml", origin, base)}\n`;
}

/** The sitemap's paths: the Studio home and every docs page file. Redirect routes have no file, so they never appear. */
export function sitemapPaths(docsFiles: string[]): string[] {
  return ["/", ...docsFiles.filter((f) => f.endsWith(".md")).map(docsUrlForFile)];
}
