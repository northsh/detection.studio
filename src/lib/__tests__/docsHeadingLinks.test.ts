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
