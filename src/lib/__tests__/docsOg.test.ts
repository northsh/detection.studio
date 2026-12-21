import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { describe, expect, it } from "bun:test";
import { ogImageFile, ogImageUrl } from "../ogImage";
import { collectCards, LOGOS, readableAccent, readNav, ruleLines, renderAllOgImages, renderOgImage } from "../plugins/docsOgPlugin";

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

  it("shows a platform page's own logo, and a technique page's first rule", () => {
    const cards = collectCards("src/docs/pages", nav);
    const splunk = cards.find((c) => c.path === "splunk");
    expect(splunk?.logo).toBe("splunk");
    expect(splunk?.rule).toBeUndefined();
    const windash = cards.find((c) => c.path === "deeper/windash");
    expect(windash?.logo).toBeUndefined();
    expect(windash?.rule?.[0]).toBe("detection:");
    expect(windash?.rule).toContain("  selection_cli:");
    expect(cards.find((c) => c.path === "coverage/scoping")?.rule).toBeUndefined();
    expect(cards.every((c) => !c.rule || c.attack?.length)).toBe(true);
    expect(cards.every((c) => !c.logo || c.logo in LOGOS)).toBe(true);
    expect(cards.every((c) => (c.rule?.length ?? 0) <= 8)).toBe(true);
    const F = "```";
    expect(ruleLines(`${F}sigma live\ntitle: x\ndetection:\n  sel: # why\n    a: 1\n  condition: sel\nlevel: high\n${F}\n`)).toEqual([
      "detection:",
      "  sel:",
      "    a: 1",
      "  condition: sel",
    ]);
    expect(ruleLines("no live blocks")).toBeUndefined();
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
