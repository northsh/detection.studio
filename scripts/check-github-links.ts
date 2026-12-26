/**
 * Checks the handbook against the public repositories it cites:
 *   - every link to a file on GitHub still opens,
 *   - a link that names a Sigma rule by its title, or part of it, uses the current one,
 *   - every Atomic Red Team test a page runs still exists.
 *
 *   bun run docs:links
 *
 * Run it by hand or before a review: other people's repositories change at any
 * time, so it must not decide whether this site deploys.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const PAGES = join(import.meta.dir, "../src/docs/pages");
const AT_ONCE = 24;

interface Link {
  text: string;
  url: string;
  pages: Set<string>;
}
const links = new Map<string, Link>();
const tests = new Map<string, Set<string>>();

for (const page of readdirSync(PAGES, { recursive: true, encoding: "utf8" })) {
  if (!page.endsWith(".md")) continue;
  const text = readFileSync(join(PAGES, page), "utf8");
  // A file name can hold one pair of brackets
  for (const [, label, url] of text.matchAll(/\[([^\]]+)\]\((https:\/\/github\.com\/[^/\s]+\/[^/\s]+\/blob\/(?:[^()\s]|\([^()\s]*\))+)\)/g)) {
    const key = `${label} ${url}`;
    if (!links.has(key)) links.set(key, { text: label.replace(/^[\w ]+: |^SigmaHQ's | rule$/g, ""), url, pages: new Set() });
    links.get(key)!.pages.add(page);
  }
  for (const block of text.matchAll(/^```powershell[^\n]*\n([\s\S]*?)^```/gm)) {
    if (!block[1].includes("Invoke-AtomicTest")) continue;
    for (const [id] of block[1].matchAll(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/g)) tests.set(id, (tests.get(id) ?? new Set()).add(page));
  }
}

const raw = (url: string) => url.replace(/#.*$/, "").replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/");
async function get(url: string): Promise<{ status: number; text: string }> {
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(15_000) });
      if (response.status < 429 || attempt === 2) return { status: response.status, text: response.ok ? await response.text() : "" };
    } catch {
      if (attempt === 2) return { status: 0, text: "" };
    }
    await Bun.sleep(1000 * (attempt + 1));
  }
}

const files = new Map<string, { status: number; text: string }>();
const queue = [...new Set([...links.values()].map((l) => raw(l.url)))];
await Promise.all(
  Array.from({ length: AT_ONCE }, async () => {
    for (let url = queue.pop(); url; url = queue.pop()) files.set(url, await get(url));
  }),
);

/** Links whose text is a title, not a phrase in a sentence: most words start with a capital */
const looksLikeTitle = (text: string) => {
  const parts = text.split(/\s+/).filter((w) => /^[A-Za-z]{4,}/.test(w));
  return parts.length > 1 && parts.filter((w) => /^[A-Z]/.test(w)).length / parts.length > 0.7;
};
const words = (title: string) => title.toLowerCase().match(/[a-z0-9]+/g) ?? [];
/** A shortened title is fine, words that are gone from it mean that the rule was renamed */
const names = (text: string, title: string) => {
  const has = new Set(words(title));
  return words(text).every((w) => has.has(w));
};

const problems: string[] = [];
for (const { text, url, pages } of links.values()) {
  const { status, text: file } = files.get(raw(url))!;
  const where = [...pages].join(", ");
  if (status !== 200) problems.push(`${where}: ${status || "no answer"} for ${url}`);
  else if (/\.ya?ml$/.test(raw(url)) && /^detection:/m.test(file) && looksLikeTitle(text)) {
    const titles = [...file.matchAll(/^title: *["']?(.*?)["']?\s*$/gm)].map((m) => m[1]);
    if (titles.length && !titles.some((t) => names(text, t))) problems.push(`${where}: "${text}" is titled "${titles[0]}" now (${url})`);
  }
}
const index = await get("https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/index.yaml");
if (index.status !== 200) problems.push("The Atomic Red Team index did not load");
else for (const [id, pages] of tests) if (!index.text.includes(id)) problems.push(`${[...pages].join(", ")}: Atomic Red Team has no test ${id}`);

for (const p of problems) console.log(p);
console.log(`${files.size} files and ${tests.size} Atomic tests checked, ${problems.length} problems`);
process.exit(problems.length ? 1 : 0);
