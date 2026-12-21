import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { describe, expect, it } from "bun:test";
import { ogImageFile, ogImageUrl } from "../ogImage";
import { collectCards, LOGOS, logosFor, readableAccent, readNav, renderAllOgImages, renderOgImage } from "../plugins/docsOgPlugin";

const nav = readNav(readFileSync("src/docs/nav.ts", "utf8"));

describe("docs social preview images", () => {
  it("maps page paths and docs URLs to image files", () => {
    expect(ogImageFile("")).toBe("images/og/docs/index.png");
    expect(ogImageFile("/docs")).toBe("images/og/docs/index.png");
    expect(ogImageFile("deeper/encoded")).toBe("images/og/docs/deeper/encoded.png");
    expect(ogImageFile("/docs/splunk/tuning")).toBe("images/og/docs/splunk/tuning.png");
    expect(ogImageUrl("splunk")).toBe("https://detection.studio/images/og/docs/splunk.png");
  });

  it("reads NAV from nav.ts as text", () => {
    expect(nav.length).toBeGreaterThan(10);
    expect(nav[0].pages).toContain("");
  });

  it("gives every page a title, its nav section and a readable accent", () => {
    const cards = collectCards("src/docs/pages", nav);
    expect(cards.length).toBeGreaterThan(50);
    expect(cards.every((c) => c.title && /^#[0-9a-f]{6}$/.test(c.accent))).toBe(true);
    expect(cards.find((c) => c.path === "deeper/obfuscation")?.label).toBe("Techniques / Execution");
    expect(new Set(cards.map((c) => ogImageFile(c.path))).size).toBe(cards.length);
  });

  it("lightens dark accents and keeps light ones", () => {
    expect(readableAccent("#d97706")).toBe("#d97706");
    expect(readableAccent("#4f46e5")).not.toBe("#4f46e5");
  });

  it("renders a 1200x630 PNG", async () => {
    const png = await renderOgImage({ path: "x", title: "Base64 offset", description: "Match Base64.", label: "Basics", accent: "#a78bfa" });
    expect(png.subarray(1, 4).toString()).toBe("PNG");
    expect(png.readUInt32BE(16)).toBe(1200);
    expect(png.readUInt32BE(20)).toBe(630);
  });

  it("reads ATT&CK IDs from the frontmatter", () => {
    expect(collectCards("src/docs/pages", nav).find((c) => c.path === "deeper/windash")?.attack).toEqual(["T1027.010"]);
  });

  it("shows a platform page's own logo, else its live examples' platforms", () => {
    const cards = collectCards("src/docs/pages", nav);
    expect(cards.find((c) => c.path === "splunk")?.logos).toEqual(["splunk"]);
    expect(cards.find((c) => c.path === "deeper/windash")?.logos).toEqual(["splunk", "elastic", "kql"]);
    expect(cards.flatMap((c) => c.logos ?? []).every((key) => key in LOGOS)).toBe(true);
    const F = "```";
    expect(logosFor(`${F}sigma live targets="kusto@sentinel_asim,eql,lucene"\ntitle: x\n${F}\n`, undefined)).toEqual(["kql", "elastic"]);
    expect(logosFor("no live blocks", "shield")).toEqual([]);
  });

  it("reuses cached cards, renders changed ones and prunes the rest", async () => {
    const root = mkdtempSync(join(tmpdir(), "docs-og-"));
    const pages = join(root, "pages");
    const cache = join(root, "cache");
    mkdirSync(pages);
    const navFile = join(root, "nav.ts");
    writeFileSync(navFile, 'export const NAV = [\n  { title: "Basics", pages: ["a", "b"] },\n];\n');
    writeFileSync(join(pages, "a.md"), "---\ntitle: Page A\n---\n");
    writeFileSync(join(pages, "b.md"), "---\ntitle: Page B\n---\n");
    try {
      expect((await renderAllOgImages(pages, navFile, cache)).rendered).toBe(2);
      const second = await renderAllOgImages(pages, navFile, cache);
      expect(second.rendered).toBe(0);
      expect(second.files.map(([f]) => f).sort()).toEqual(["images/og/docs/a.png", "images/og/docs/b.png"]);
      writeFileSync(join(pages, "b.md"), "---\ntitle: Page B, renamed\n---\n");
      expect((await renderAllOgImages(pages, navFile, cache)).rendered).toBe(1);
      expect(readdirSync(cache)).toHaveLength(2);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
