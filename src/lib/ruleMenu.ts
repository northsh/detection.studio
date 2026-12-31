/**
 * Small edits of a rule's text for the editor's menus: the test under the
 * cursor and the keys at the top. Each returns the whole text with one place
 * changed, so comments and quoting stay and the editor can undo it.
 */
import { isMap, isScalar, isSeq, parseDocument, type Node, type YAMLMap } from "yaml";

/** The rule at a place in a file that can hold several, split by `---` */
export function ruleAt(text: string, offset: number): [start: number, end: number] {
  let start = 0;
  for (const m of text.matchAll(/^---[ \t]*(#.*)?$/gm)) {
    if (m.index > offset && text.slice(start, m.index).trim()) return [start, m.index];
    start = m.index + m[0].length;
  }
  return [start, text.length];
}

/** A field test: `Image|endswith: [/curl, /wget]` */
export interface TestAtCursor {
  field: string;
  modifiers: string[];
  values: number;
  /** Where the key is written, quotes included */
  key: [number, number];
  /** Text to cut to remove the test. Missing when it is the only one: an empty selection matches every event */
  cut?: [number, number];
  /** The other keys of the same map */
  siblings: string[];
}

export function testAt(text: string, offset: number): TestAtCursor | null {
  const [from, to] = ruleAt(text, offset);
  const doc = parseDocument(text.slice(from, to));
  if (doc.errors.length || !isMap(doc.contents)) return null;
  const detection = doc.contents.get("detection");
  if (!isMap(detection)) return null;
  const maps = detection.items.flatMap((p) => (isMap(p.value) ? [p.value] : isSeq(p.value) ? p.value.items.filter(isMap) : [])) as YAMLMap[];
  for (const map of maps) {
    // Flow maps such as {Image: x} are left alone
    if (map.flow) continue;
    for (const [i, pair] of map.items.entries()) {
      const range = isScalar(pair.key) && pair.key.range;
      if (!range) continue;
      const start = from + range[0];
      const lineStart = text.lastIndexOf("\n", start - 1) + 1;
      const value = pair.value as Node | null;
      // A block list's range runs on to the next key
      const written = text.slice(0, from + Math.max(range[1], value?.range?.[1] ?? 0)).trimEnd().length;
      const newline = text.indexOf("\n", written);
      const lineEnd = newline < 0 ? text.length : newline;
      if (offset < lineStart || offset > lineEnd) continue;
      const [field, ...modifiers] = String((pair.key as { value: unknown }).value).split("|");
      const next = map.items[i + 1]?.key;
      return {
        field,
        modifiers,
        values: isSeq(value) ? value.items.length : 1,
        key: [start, from + range[1]],
        // The first test of a list entry follows its dash, which stays
        cut: map.items.length < 2 ? undefined : isScalar(next) && next.range ? [start, from + next.range[0]] : [lineStart, Math.min(lineEnd + 1, text.length)],
        siblings: map.items.filter((p) => p !== pair && isScalar(p.key)).map((p) => String((p.key as { value: unknown }).value)),
      };
    }
  }
  return null;
}

const splice = (text: string, [start, end]: [number, number], put: string) => text.slice(0, start) + put + text.slice(end);

export const MATCHES = [
  { id: "", label: "Is" },
  { id: "contains", label: "Contains" },
  { id: "startswith", label: "Starts with" },
  { id: "endswith", label: "Ends with" },
  { id: "re", label: "Matches regex" },
] as const;
export type Match = (typeof MATCHES)[number]["id"];

/** How the test compares, or undefined for one with a modifier of another kind (`cidr`, `gt`, `base64`) */
export function matchOf(test: TestAtCursor): Match | undefined {
  const own = test.modifiers.filter((m) => !["all", "cased", "windash"].includes(m));
  if (!own.length) return "";
  return own.length === 1 ? MATCHES.find((m) => m.id === own[0])?.id : undefined;
}

/** Writes the test's key with other modifiers, or returns null when its selection already has that key */
export function withModifiers(text: string, test: TestAtCursor, modifiers: string[]): string | null {
  const key = [test.field, ...modifiers].join("|");
  if (test.siblings.includes(key)) return null;
  const quote = /^["']/.exec(text.slice(...test.key))?.[0] ?? "";
  return splice(text, test.key, quote + key + quote);
}

export function matching(test: TestAtCursor, match: Match): string[] {
  const kept = test.modifiers.filter((m) => m === "cased" || (m === "all" && match) || (m === "windash" && match && match !== "re"));
  return match ? [match, ...kept] : kept;
}
export const toggled = (test: TestAtCursor, modifier: string) =>
  test.modifiers.includes(modifier) ? test.modifiers.filter((m) => m !== modifier) : [...test.modifiers, modifier];

export const withoutTest = (text: string, test: TestAtCursor) => (test.cut ? splice(text, test.cut, "") : text);

// ── Keys at the top ─────────────────────────────────────────────

/** The order SigmaHQ writes them in, for a key the rule doesn't have yet */
const ORDER = [
  "title",
  "id",
  "related",
  "name",
  "status",
  "description",
  "references",
  "author",
  "date",
  "modified",
  "tags",
  "logsource",
  "detection",
  "correlation",
];
ORDER.push("fields", "falsepositives", "level");

export function topValue(text: string, key: string, offset = 0): string | undefined {
  const rule = text.slice(...ruleAt(text, offset));
  const value = new RegExp(`^${key}:[ \\t]+(.*?)[ \\t]*(?:[ \\t]#.*)?\\r?$`, "m").exec(rule)?.[1];
  return value?.replace(/^(["'])(.*)\1$/, "$2") || undefined;
}

export function withTop(text: string, key: string, value: string, offset = 0): string {
  const [from, to] = ruleAt(text, offset);
  const rule = text.slice(from, to);
  const line = new RegExp(`^(${key}:)[ \\t]*(?:[^\\s#][^\\r\\n]*?)?([ \\t]+#[^\\r\\n]*)?(?=\\r?$)`, "m");
  if (line.test(rule))
    return splice(
      text,
      [from, to],
      rule.replace(line, (_all, name, comment = "") => `${name} ${value}${comment}`),
    );
  // After the last key that comes before it, with whatever is indented under that
  const before = ORDER.slice(0, ORDER.indexOf(key));
  let at = -1;
  for (const m of rule.matchAll(/^([a-z_]+):.*(?:\r?\n(?:[ \t-].*|(?=\r?\n[ \t-])))*/gm)) if (before.includes(m[1])) at = from + m.index + m[0].length;
  if (at < 0) return splice(text, [from, from], `${from ? "\n" : ""}${key}: ${value}${from ? "" : "\n"}`);
  return splice(text, [at, at], `\n${key}: ${value}`);
}

/** ATT&CK techniques the rule is tagged with: T1059.001 */
export const techniques = (text: string, offset = 0) => [
  ...new Set([...text.slice(...ruleAt(text, offset)).matchAll(/\battack\.(t\d{4}(?:\.\d{3})?)\b/gi)].map((m) => m[1].toUpperCase())),
];
