/**
 * Focus lines for the docs' editors: highlight the lines a passage talks
 * about and dim the rest. Lines are matched by their text, so the highlight
 * follows them when the reader edits above.
 */
import type { PrismEditor } from "prism-code-editor";

/** "3,5-7" → [3, 5, 6, 7] (1-based line numbers) */
export function parseRanges(spec: string): number[] {
  return spec
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .flatMap((part) => {
      const [from, to = from] = part.split("-").map((n) => Number.parseInt(n, 10));
      if (!Number.isFinite(from) || !Number.isFinite(to)) return [];
      return Array.from({ length: Math.max(0, to - from + 1) }, (_, i) => from + i);
    });
}

/**
 * The given 1-based lines, as "text" plus which repeat of that text each one
 * is ("CommandLine: x\u00001" is the second line reading "CommandLine: x"),
 * so a highlight lands on the intended copy of a repeated line.
 */
export function linesAt(text: string, numbers: number[]): string[] {
  const lines = text.split("\n").map((l) => l.trim());
  return numbers.flatMap((n) => {
    const line = lines[n - 1];
    if (!line) return [];
    const repeat = lines.slice(0, n - 1).filter((l) => l === line).length;
    return [`${line}\u0000${repeat}`];
  });
}

/** Lines of a pipeline that name one of the rule's fields (as a mapping key or value). */
export function linesNamingFields(pipeline: string, fields: string[]): string[] {
  if (!fields.length) return [];
  // Some pipelines map lower-cased names (Loki's Okta pipeline maps "eventtype")
  const pattern = new RegExp(`^\\s*-?\\s*['"]?(${fields.map(escape).join("|")})['"]?\\s*:`, "i");
  return pipeline
    .split("\n")
    .filter((line) => pattern.test(line))
    .map((line) => line.trim());
}

/** Field names used in a rule's detection (the part before any |modifier). */
export function ruleFields(rule: string): string[] {
  const detection = rule.split(/^detection:\s*$/m)[1]?.split(/^\S/m)[0] ?? "";
  const keys = [...detection.matchAll(/^([ \t]+)(-[ \t]*)?([A-Za-z_][\w.-]*)(?:\|[\w|]+)?\s*:/gm)].map((m) => ({
    indent: m[1].length + (m[2]?.length ?? 0),
    name: m[3],
  }));
  // The shallowest keys are selection names and the condition, not fields
  const top = Math.min(...keys.map((k) => k.indent));
  return [...new Set(keys.filter((k) => k.indent > top).map((k) => k.name))];
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Mark the editor's lines whose text is in `focus`. Returns the first marked
 * line, so the caller can scroll it into view.
 */
export function applyFocus(editor: PrismEditor, focus: string[]): HTMLElement | null {
  // Entries with a repeat index pick one copy; plain text picks every copy
  const wanted = new Set(focus);
  const seen = new Map<string, number>();
  let first: HTMLElement | null = null;
  editor.value.split("\n").forEach((raw, i) => {
    const text = raw.trim();
    const repeat = seen.get(text) ?? 0;
    seen.set(text, repeat + 1);
    // editor.lines[0] is the overlay; code lines start at 1
    const line = editor.lines?.[i + 1] as HTMLElement | undefined;
    if (!line) return;
    const on = text !== "" && (wanted.has(text) || wanted.has(`${text}\u0000${repeat}`));
    line.classList.toggle("focus-line", on);
    if (on && !first) first = line;
  });
  editor.container.classList.toggle("has-focus", wanted.size > 0);
  return first;
}
