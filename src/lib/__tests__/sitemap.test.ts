import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { buildRobots, buildSitemap, docsUrlForFile, sitemapPaths } from "@/lib/sitemap";

const root = path.resolve(__dirname, "../../..");
const pageFiles = readdirSync(path.join(root, "src/docs/pages"), { recursive: true }).map(String);

describe("sitemap", () => {
  it("maps page files to docs URLs like nav.ts", () => {
    expect(docsUrlForFile("index.md")).toBe("/docs");
    expect(docsUrlForFile("splunk/index.md")).toBe("/docs/splunk");
    expect(docsUrlForFile("deeper/clickfix.md")).toBe("/docs/deeper/clickfix");
    expect(docsUrlForFile("./pages/edge/cloudflare.md")).toBe("/docs/edge/cloudflare");
  });

  it("lists the home page and every docs page once", () => {
    const xml = buildSitemap(sitemapPaths(pageFiles));
    const locs = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
    expect(locs).toContain("https://detection.studio/");
    expect(locs).toContain("https://detection.studio/labs");
    expect(locs).toContain("https://detection.studio/docs");
    expect(locs).toContain("https://detection.studio/docs/deeper/clickfix");
    expect(new Set(locs).size).toBe(locs.length);
    expect(locs.length).toBe(pageFiles.filter((f) => f.endsWith(".md")).length + 2);
    expect(xml).not.toContain("lastmod");
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
  });

  it("leaves out the redirect routes in REDIRECTS", () => {
    // nav.ts needs Vite's virtual modules, so read the keys from its source
    const nav = readFileSync(path.join(root, "src/docs/nav.ts"), "utf8");
    const block = nav.slice(nav.indexOf("export const REDIRECTS"));
    const body = block.slice(block.indexOf("{") + 1, block.indexOf("};"));
    const keys = [...body.matchAll(/^\s*"?([\w/-]+)"?\s*:/gm)].map((m) => m[1]);
    expect(keys.length).toBeGreaterThan(3);
    const paths = new Set(sitemapPaths(pageFiles));
    for (const key of keys) expect(paths.has(`/docs/${key}`), key).toBe(false);
  });

  it("escapes XML and honours a base path", () => {
    expect(buildSitemap(["/docs/a&b"])).toContain("https://detection.studio/docs/a&amp;b");
    expect(buildSitemap(["/"], "https://example.com", "/repo/pr-1/")).toContain("<loc>https://example.com/repo/pr-1/</loc>");
  });

  it("points robots.txt at the sitemap", () => {
    expect(buildRobots()).toBe("User-agent: *\nAllow: /\n\nSitemap: https://detection.studio/sitemap.xml\n");
  });
});
