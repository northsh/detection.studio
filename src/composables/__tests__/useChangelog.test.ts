import { describe, expect, it } from "bun:test";
import { inlineVideos, releaseSections, useChangelog } from "../useChangelog";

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
    const html = markdownToHtml('## Demo\n\n<video autoplay muted loop>\n  <source src="/x.mp4" />\n</video>');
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

describe("releaseSections", () => {
  it("cuts notes at their headings, with the lists apart", () => {
    const [first, second] = releaseSections("# Release\n\n## One\n\n![A list](/changelogs/images/labs)\n\nText\n\n- a\n- b\n\n## Two\n\n- c");
    expect(first).toMatchObject({ title: "One", items: 2 });
    expect(first.html).toContain("labs-phone-dark.webp");
    expect(first.html).toContain('alt="A list"');
    expect(first.html).not.toContain("<li>");
    expect(second).toMatchObject({ title: "Two", html: "", items: 1 });
  });

  it("keeps text that has no heading", () => {
    expect(releaseSections("# Release\n\nHello")).toMatchObject([{ title: "", items: 0 }]);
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
      for (const [, image] of body.matchAll(/!\[[^\]]+\]\(\/changelogs\/([^)]+)\)/g))
        for (const kind of ["light", "dark", "phone-light", "phone-dark"]) expect(existsSync(new URL(`${image}-${kind}.webp`, dir))).toBe(true);
      // Every embedded video must play inline on iOS.
      for (const tag of body.match(/<video\b[^>]*>/gi) ?? []) expect(tag).toMatch(/playsinline/);
    }
  });
});

describe("markdownToHtml lists", () => {
  const { markdownToHtml } = useChangelog();
  const count = (html: string, re: RegExp) => html.match(re)?.length ?? 0;

  it.each([
    ["one item", "- a", 1, 1],
    ["three items", "- a\n- b\n- c", 1, 3],
    ["two lists split by a paragraph", "- a\n- b\n\nText\n\n- c", 2, 3],
    ["a list after a heading", "## New\n\n- a\n- b", 1, 2],
    ["a list right after text", "Intro:\n- a\n- b", 1, 2],
    ["bold items with links", "- **A** - [x](https://x)\n- **B** - y", 1, 2],
  ])("%s", (_l, md, lists, items) => {
    const html = markdownToHtml(md);
    expect(count(html, /<ul\b/g)).toBe(lists);
    expect(count(html, /<li>/g)).toBe(items);
    expect(html).not.toMatch(/<\/li><br \/>/);
  });

  it.each([
    ["# Title", "<h1>Title</h1>"],
    ["## Sub", "<h2>Sub</h2>"],
    ["### Small", "<h3>Small</h3>"],
    ["**bold**", "<strong>bold</strong>"],
    ["---", "<hr />"],
    ["[a](https://b.c)", '<a href="https://b.c" target="_blank" rel="noopener noreferrer">a</a>'],
  ])("renders %j", (md, html) => {
    expect(markdownToHtml(md)).toContain(html);
  });
});
