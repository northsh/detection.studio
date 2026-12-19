import { describe, expect, it } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import MarkdownIt from "markdown-it";
import anchor from "markdown-it-anchor";
import { pageToc, slugify } from "@/docs/markdown";

const PAGES = join(__dirname, "../../docs/pages");
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : []));

describe("pageToc", () => {
  it("skips headings inside code fences and numbers repeats", () => {
    const toc = pageToc("---\ntitle: x\n---\n## One\n```yaml\n## not a heading\n```\n### `code` and [link](/x)\n## One\n");
    expect(toc).toEqual([
      { id: "one", text: "One", level: 2 },
      { id: "code-and-link", text: "code and link", level: 3 },
      { id: "one-1", text: "One", level: 2 },
    ]);
  });

  it("gives every page the ids markdown-it-anchor renders", () => {
    const md = new MarkdownIt({ html: true, typographer: true }).use(anchor, { level: [2, 3], slugify });
    for (const file of files(PAGES)) {
      const source = readFileSync(file, "utf8");
      const html = md.render(source.replace(/^---\r?\n[\s\S]*?\r?\n---/, ""));
      const rendered = [...html.matchAll(/<h[23] id="([^"]+)"/g)].map((m) => m[1]);
      expect(
        pageToc(source).map((h) => h.id),
        file,
      ).toEqual(rendered);
    }
  });
});
