import { beforeAll, describe, expect, it } from "bun:test";
import { createMarkdownExit, type PluginWithOptions } from "markdown-exit";
import anchor from "markdown-it-anchor";
import { createDocsHighlighter, docsMarkdown, slugify } from "@/docs/markdown";

describe("heading links and zoomable images", () => {
  let render: (src: string) => string;
  beforeAll(async () => {
    const md = createMarkdownExit({ html: true, linkify: true });
    md.use(anchor as unknown as PluginWithOptions, { level: [2, 3], slugify });
    docsMarkdown(md, await createDocsHighlighter());
    render = (src) => md.render(src) as string;
  });

  it("adds a section link to h2 and h3 only", () => {
    const html = render("# Top\n\n## Run keys\n\n### Sub part\n\n#### Deep\n");
    expect(html).toContain('<a class="heading-anchor" href="#run-keys" aria-label="Copy link to this section">');
    expect(html).toContain('href="#sub-part"');
    expect(html.match(/heading-anchor/g)).toHaveLength(2);
  });

  it("keeps the References list working", () => {
    expect(render("## References\n\n- [CISA: Advisory](https://www.cisa.gov/a)\n")).toContain("<References data=");
  });

  it("marks markdown images as zoomable", () => {
    const html = render("![A diagram](/images/a.png)");
    expect(html).toMatch(/<img [^>]*data-zoom=""[^>]*tabindex="0"/);
  });
});

describe("callouts", () => {
  let render: (src: string) => string;
  beforeAll(async () => {
    const md = createMarkdownExit({ html: true, linkify: true });
    docsMarkdown(md, await createDocsHighlighter());
    render = (src) => md.render(src) as string;
  });

  it("renders a success callout with its title", () => {
    const html = render("> [!SUCCESS] Every event passes\n> The rule is done.\n");
    expect(html).toContain('class="callout callout-success"');
    expect(html).toContain('<span class="callout-title">Every event passes</span>');
  });

  it("folds a callout marked with a minus into a closed details element", () => {
    const html = render("> [!TIP]- Show the `windash` fix\n> Add the modifier.\n>\n> - one\n\nAfter.\n");
    expect(html).toMatch(
      /<details class="callout callout-tip callout-fold" data-callout="tip">\s*<summary><span class="callout-title">Show the <code[^>]*>windash<\/code> fix<\/span><\/summary>/,
    );
    expect(html).toContain("<p>Add the modifier.</p>");
    expect(html).toContain("<li>one</li>");
    expect(html.indexOf("</details>")).toBeLessThan(html.indexOf("After."));
    expect(html).not.toContain("blockquote");
  });

  it("opens a callout marked with a plus, and titles one with no title line", () => {
    expect(render("> [!NOTE]+ More\n> Text.\n")).toMatch(/<details [^>]*data-callout="note" open>/);
    expect(render("> [!TIP]-\n> The answer.\n")).toContain("Show the answer");
  });
});
