import { describe, expect, it } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { pageToc } from "@/docs/markdown";
import { docsPathOf, expandCards } from "@/lib/docsMarkdownExport";

const PAGES = join(__dirname, "../../docs/pages");
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : []));
const pages = new Map(files(PAGES).map((f) => [docsPathOf(relative(PAGES, f)), readFileSync(f, "utf8")]));

describe("docs cards", () => {
  it("link to pages and sections that exist", () => {
    const broken: string[] = [];
    for (const [path, source] of pages)
      for (const [, href] of source.matchAll(/<Card\b[^>]*\bhref="\/docs\/?([^"]*)"/g)) {
        const [target, id] = href.split("#");
        const page = pages.get(target);
        if (page === undefined || (id && !pageToc(page).some((h) => h.id === id))) broken.push(`${path || "index"} -> ${href}`);
      }
    expect(broken).toEqual([]);
  });

  it("become a list of links in the markdown copy", () => {
    const source =
      '<Cards>\n<Card href="/docs/testing">Test events.</Card>\n<Card href="/docs/time#late-events" title="Late events">Look-back.</Card>\n</Cards>';
    expect(expandCards(source, new Map([["testing", "Testing detections"]]))).toBe(
      "- [Testing detections](/docs/testing): Test events.\n- [Late events](/docs/time#late-events): Look-back.",
    );
  });
});

describe("inline code", () => {
  it("leaves commands that would wrap in a callout to a code block", () => {
    const long: string[] = [];
    for (const [path, source] of pages) {
      let fence = false;
      for (const line of source.split("\n")) {
        if (/^>?\s*```/.test(line)) fence = !fence;
        else if (!fence && line.startsWith(">"))
          for (const [, code] of line.matchAll(/`([^`]+)`/g)) if (code.length > 60 && code.includes(" ")) long.push(`${path}: ${code}`);
      }
    }
    expect(long).toEqual([]);
  });
});
