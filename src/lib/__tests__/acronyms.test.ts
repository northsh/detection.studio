import { describe, expect, it } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

/**
 * Acronyms a reader may not know: on every docs page, the first use in prose
 * must sit next to its expansion, e.g. "IOC (indicator of compromise)".
 */
const ACRONYMS: Record<string, RegExp> = {
  IOC: /indicators? of compromise/i,
  CTID: /center for threat-informed defense/i,
  TTP: /tactics, techniques,? and procedures/i,
  EDR: /endpoint detection and response/i,
  SOC: /security operations cent(er|re)/i,
};

const PAGES = join(__dirname, "../../docs/pages");
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : []));

/** The page's prose: no frontmatter, code fences, inline code, link targets or HTML tags */
function prose(source: string) {
  return source
    .replace(/^---\r?\n[\s\S]*?\r?\n---/, "")
    .replace(/^## References[\s\S]*$/m, "")
    .replace(/SOC Prime/g, "")
    .replace(/^(```|~~~)[\s\S]*?^\1/gm, "")
    .replace(/`[^`\n]*`/g, "")
    .replace(/\]\([^)]*\)/g, "]")
    .replace(/<[^>]+>/g, " ");
}

describe("acronyms", () => {
  for (const file of files(PAGES)) {
    it(`are spelled out at first use in ${file.slice(PAGES.length + 1)}`, () => {
      const text = prose(readFileSync(file, "utf8"));
      for (const [short, long] of Object.entries(ACRONYMS)) {
        const at = text.search(new RegExp(`\\b${short}s?\\b`));
        if (at < 0) continue;
        const near = text.slice(Math.max(0, at - 90), at + short.length + 90);
        expect(long.test(near), `${short} first used without "${long.source}" nearby: …${text.slice(at - 40, at + 40).replace(/\n/g, " ")}…`).toBe(true);
      }
    });
  }
});
