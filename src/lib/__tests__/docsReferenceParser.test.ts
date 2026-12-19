import { beforeAll, describe, expect, it } from "bun:test";
import { createMarkdownExit } from "markdown-exit";
import { createDocsHighlighter, docsMarkdown } from "@/docs/markdown";
import { parseReferenceLine, referenceKind } from "@/components/docs/references";

describe("parseReferenceLine", () => {
  it("splits the publisher from the title", () => {
    expect(parseReferenceLine("- [Wiz: ARTEX in the wild](https://www.wiz.io/blog/artex)")).toEqual({
      publisher: "Wiz",
      title: "ARTEX in the wild",
      url: "https://www.wiz.io/blog/artex",
      domain: "wiz.io",
      kind: "research",
    });
  });

  it("keeps colons after the first in the title", () => {
    expect(parseReferenceLine("- [Mandiant: CVE-2023-34362: MOVEit](https://cloud.google.com/blog/x)")?.title).toBe("CVE-2023-34362: MOVEit");
  });

  it("takes the publisher from the domain when the text has none", () => {
    const r = parseReferenceLine("- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)");
    expect(r).toMatchObject({ publisher: "github.com", title: "sigma-cli", kind: "rules" });
  });

  it("returns null for a line that isn't a link item", () => {
    expect(parseReferenceLine("Some prose")).toBeNull();
  });
});

describe("referenceKind", () => {
  it.each([
    ["cisa.gov", "gov"],
    ["cyber.gov.au", "gov"],
    ["blueprint.asd.gov.au", "gov"],
    ["ncsc.gov.uk", "gov"],
    ["nvlpubs.nist.gov", "gov"],
    ["learn.microsoft.com", "docs"],
    ["docs.aws.amazon.com", "docs"],
    ["attack.mitre.org", "docs"],
    ["github.com", "rules"],
    ["specterops.io", "research"],
  ])("%s is %s", (domain, kind) => expect<string>(referenceKind(domain)).toBe(kind));
});

describe("docs markdown rendering", () => {
  let render: (src: string) => string;
  beforeAll(async () => {
    const md = createMarkdownExit({ html: true, linkify: true });
    docsMarkdown(md, await createDocsHighlighter());
    render = (src) => md.render(src) as string;
  });

  it("turns a References list into the References component", () => {
    const html = render("## References\n\n- [CISA: Advisory](https://www.cisa.gov/a)\n- [Elastic: Docs](https://www.elastic.co/b)\n");
    const m = /<References data="([^"]+)" \/>/.exec(html);
    expect(m).not.toBeNull();
    const items = JSON.parse(Buffer.from(m![1], "base64").toString("utf8"));
    expect(items.map((i: { publisher: string; kind: string }) => [i.publisher, i.kind])).toEqual([
      ["CISA", "gov"],
      ["Elastic", "research"],
    ]);
    expect(html).not.toContain("<ul>");
  });

  it("folds the Repository column of a rule table into a badge", () => {
    const html = render(
      "| Rule | Repository | Covers |\n| --- | --- | --- |\n| [Rule A](https://github.com/SigmaHQ/sigma/blob/master/rules/a.yml) | SigmaHQ/sigma | `x` only |\n",
    );
    expect(html).not.toContain("<th>Repository");
    expect(html.match(/<th>/g)).toHaveLength(2);
    expect(html.match(/<td>/g)).toHaveLength(2);
    expect(html).toContain('<span class="rule-repo" title="Repository">SigmaHQ/sigma</span>');
    expect(html).toContain("data-rule=");
    expect(html).toContain('class="rule-studio"');
  });

  it("leaves other tables alone", () => {
    const html = render("| A | Repository | C |\n| --- | --- | --- |\n| 1 | 2 | 3 |\n");
    expect(html.match(/<td>/g)).toHaveLength(3);
  });
});
