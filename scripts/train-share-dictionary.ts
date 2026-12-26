/**
 * Writes the dictionary that share links are compressed with
 * (src/lib/share/dictionary1.json). It holds phrases that several rules share,
 * from a folder of SigmaHQ rules and this repository's templates and docs.
 *
 *   bun scripts/train-share-dictionary.ts <folder of rules> <version>
 *
 * A dictionary that shipped can never change, because the links made with it
 * need it to open. To improve on it, train a new version and add it to
 * DICTIONARIES in src/lib/share/link.ts, beside the old one.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { PAYLOAD_SAMPLE } from "../src/lib/share/payload.ts";

/** Deflate looks back 32 KB, less the longest match */
const SIZE = 32_500;
/** Phrases are built from pieces of this many characters, and scored by how many rules hold them */
const PIECE = 8;
const SEGMENT = 96;
/** Rarer phrases are one author's own words */
const MIN_RULES = 3;

const [folder, version] = process.argv.slice(2);
const target = path.resolve(`src/lib/share/dictionary${version}.json`);
if (!folder || !version) throw new Error("Usage: bun scripts/train-share-dictionary.ts <folder of rules> <version>");
if (existsSync(target)) throw new Error(`${target} exists. Links that people shared need it as it is: train a new version.`);

const files = (dir: string, ext: RegExp) =>
  readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((f) => ext.test(f))
    .sort()
    .map((f) => readFileSync(path.join(dir, f), "utf8"));
const fences = (text: string) => [...text.matchAll(/^```(?:sigma|yaml)[^\n]*\n([\s\S]*?)^```/gm)].map((m) => m[1]);
const isSigma = (text: string) => /^(title|name|detection|transformations|filter):/m.test(text);
const templates = files("src/templates", /Template\.ts$/).flatMap((t) => [...t.matchAll(/`([^`]*)`/g)].map((m) => m[1]).filter(isSigma));
const texts = [...new Set([...files(folder, /\.ya?ml$/), ...files("src/docs/pages", /\.md$/).flatMap(fences).filter(isSigma), ...templates])];

const rulesWith = new Map<string, number>();
for (const t of texts) {
  const own = new Set<string>();
  for (let i = 0; i + PIECE <= t.length; i++) own.add(t.slice(i, i + PIECE));
  for (const p of own) rulesWith.set(p, (rulesWith.get(p) ?? 0) + 1);
}
const common = (piece: string) => (rulesWith.get(piece) ?? 0) >= MIN_RULES;

// Candidates: stretches of text in which every piece is common
const segments = new Set<string>();
for (const t of texts)
  for (let i = 0; i + PIECE <= t.length; i++) {
    let end = i;
    while (end + PIECE <= t.length && common(t.slice(end, end + PIECE))) end++;
    if (end === i) continue;
    const run = t.slice(i, end + PIECE - 1);
    for (let k = 0; k < run.length; k += SEGMENT) {
      const s = run.slice(Math.max(0, k - 4), k + SEGMENT);
      if (s.length >= PIECE) segments.add(s);
    }
    i = end;
  }

// Take the segment with the most new, common pieces for its length, again and again
const covered = new Set<string>();
function score(s: string) {
  const fresh = new Set<string>();
  for (let i = 0; i + PIECE <= s.length; i++) if (!covered.has(s.slice(i, i + PIECE))) fresh.add(s.slice(i, i + PIECE));
  let sum = 0;
  for (const p of fresh) sum += rulesWith.get(p)! - 1;
  return sum / (s.length + 3);
}
const queue = [...segments].map((s) => ({ s, score: score(s) })).sort((a, b) => b.score - a.score);
const chosen: string[] = [];
let length = PAYLOAD_SAMPLE.length;
while (queue.length && length < SIZE) {
  const { s } = queue.shift()!;
  const now = score(s);
  if (now <= 0) continue;
  if (queue.length && now < queue[0].score) {
    let [low, high] = [0, queue.length];
    while (low < high) {
      const mid = (low + high) >> 1;
      if (queue[mid].score > now) low = mid + 1;
      else high = mid;
    }
    queue.splice(low, 0, { s, score: now });
    continue;
  }
  chosen.push(s);
  length += s.length;
  for (let i = 0; i + PIECE <= s.length; i++) covered.add(s.slice(i, i + PIECE));
}
// Nearby text costs fewer bits to refer to, so the most common phrases go last
const text = chosen.reverse().join("") + PAYLOAD_SAMPLE;
writeFileSync(target, `${JSON.stringify(text)}\n`);
console.log(`${path.relative(".", target)}: ${text.length} characters from ${texts.length} rules`);
