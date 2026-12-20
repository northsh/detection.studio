import { readFileSync } from "fs";
import { describe, expect, it } from "bun:test";
import { ogImageFile, ogImageUrl } from "../ogImage";
import { collectCards, readableAccent, readNav, renderOgImage } from "../plugins/docsOgPlugin";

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
});
