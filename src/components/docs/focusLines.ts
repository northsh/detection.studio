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

/** The trimmed text of the given 1-based lines. */
export function linesAt(text: string, numbers: number[]): string[] {
  const lines = text.split("\n");
  return numbers.flatMap((n) => (lines[n - 1]?.trim() ? [lines[n - 1].trim()] : []));
}

/** Lines of a pipeline that name one of the rule's fields (as a mapping key or value). */
export function linesNamingFields(pipeline: string, fields: string[]): string[] {
  if (!fields.length) return [];
  const pattern = new RegExp(`^\\s*-?\\s*['"]?(${fields.map(escape).join("|")})['"]?\\s*:`);
  return pipeline
    .split("\n")
    .filter((line) => pattern.test(line))
    .map((line) => line.trim());
}

/** Field names used in a rule's detection (the part before any |modifier). */
export function ruleFields(rule: string): string[] {
  const detection = rule.split(/^detection:\s*$/m)[1]?.split(/^\S/m)[0] ?? "";
  const fields = new Set<string>();
  for (const match of detection.matchAll(/^\s+-?\s*([A-Za-z][\w.-]*)(?:\|[\w|]+)?\s*:/gm)) {
    if (!/^(condition|timeframe)$/.test(match[1])) fields.add(match[1]);
  }
  return [...fields];
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Mark the editor's lines whose text is in `focus`. Returns the first marked
 * line, so the caller can scroll it into view.
 */
export function applyFocus(editor: PrismEditor, focus: string[]): HTMLElement | null {
  const wanted = new Set(focus);
  const values = editor.value.split("\n");
  let first: HTMLElement | null = null;
  values.forEach((text, i) => {
    // editor.lines[0] is the overlay; code lines start at 1
    const line = editor.lines?.[i + 1] as HTMLElement | undefined;
    if (!line) return;
    const on = wanted.size > 0 && wanted.has(text.trim());
    line.classList.toggle("focus-line", on);
    if (on && !first) first = line;
  });
  editor.container.classList.toggle("has-focus", wanted.size > 0);
  return first;
}
