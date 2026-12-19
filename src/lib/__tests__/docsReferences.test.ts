import { describe, it, expect } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

// Each item under "## References" renders as one link card, so it must hold exactly one link
const PAGES_DIR = fileURLToPath(new URL("../../docs/pages", import.meta.url));
const pages = (readdirSync(PAGES_DIR, { recursive: true }) as string[]).filter((f) => f.endsWith(".md"));

describe("docs References lists", () => {
  it.each(pages)("%s has one link per reference", (file) => {
    const text = readFileSync(join(PAGES_DIR, file), "utf8");
    const at = text.indexOf("\n## References");
    if (at < 0) return;
    const items = text
      .slice(at)
      .split("\n")
      .filter((line) => line.startsWith("- "));
    const bad = items.filter((line) => (line.match(/\]\(/g) ?? []).length !== 1);
    expect(bad).toEqual([]);
  });
});
