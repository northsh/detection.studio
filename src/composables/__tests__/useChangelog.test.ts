import { describe, expect, it } from "vitest";
import { inlineVideos, useChangelog } from "../useChangelog";

describe("inlineVideos", () => {
  it("adds playsinline so iOS does not take autoplaying videos full screen", () => {
    const html = inlineVideos('<video autoplay muted loop><source src="a.mp4" /></video>');
    expect(html).toContain("playsinline");
    expect(html).toContain("webkit-playsinline");
    expect(html).toContain("disablepictureinpicture");
    expect(html).toMatch(/^<video autoplay muted loop /);
  });

  it("does not duplicate attributes that are already present", () => {
    const html = inlineVideos("<video autoplay playsinline disablePictureInPicture>");
    expect(html.match(/playsinline/gi)).toHaveLength(1);
    expect(html.match(/disablepictureinpicture/gi)).toHaveLength(1);
  });

  it("handles every video and leaves other tags alone", () => {
    const html = inlineVideos("<video></video><p>x</p><VIDEO muted></VIDEO><videos>");
    expect(html.match(/playsinline webkit/g)).toHaveLength(2);
    expect(html).toContain("<videos>");
  });
});

describe("markdownToHtml", () => {
  const { markdownToHtml } = useChangelog();

  it("makes videos embedded in release notes play inline", () => {
    const html = markdownToHtml("## Demo\n\n<video autoplay muted loop>\n  <source src=\"/x.mp4\" />\n</video>");
    expect(html).toMatch(/<video autoplay muted loop playsinline/);
  });

  it("renders inline code without treating `*` as emphasis", () => {
    const html = markdownToHtml("Conditions such as `1 of selection_*` and *this*");
    expect(html).toContain("<code>1 of selection_&#42;</code>");
    expect(html).toContain('<em class="italic">this</em>');
  });

  it("renders bold list items and links", () => {
    const html = markdownToHtml("- **A** - [docs](https://example.com)");
    expect(html).toContain('<ul class="list-disc"><li><strong>A</strong>');
    expect(html).toContain('<a href="https://example.com" target="_blank"');
  });
});

describe("changelog manifest", () => {
  it("lists releases newest first, each with an existing file", async () => {
    const { readFileSync, existsSync } = await import("node:fs");
    const dir = new URL("../../../public/changelogs/", import.meta.url);
    const manifest = JSON.parse(readFileSync(new URL("manifest.json", dir), "utf8"));
    const dates = manifest.releases.map((r: { date: string }) => r.date);
    expect([...dates].sort().reverse()).toEqual(dates);
    for (const r of manifest.releases) {
      expect(existsSync(new URL(r.file, dir))).toBe(true);
      const body = readFileSync(new URL(r.file, dir), "utf8");
      // Every embedded video must play inline on iOS.
      for (const tag of body.match(/<video\b[^>]*>/gi) ?? []) expect(tag).toMatch(/playsinline/);
    }
  });
});
