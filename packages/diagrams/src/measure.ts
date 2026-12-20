/**
 * Text measurement and line breaking from DM Sans's own glyph advances
 * (metrics.json, written by scripts/build-metrics.ts). Diagram text is drawn with
 * kerning and ligatures off, so a line is exactly as wide as the sum of its advances
 * in Node, in tests and in the browser.
 */
import metrics from "./metrics.json";

export type Face = "regular" | "semibold";

export interface TextStyle {
  face: Face;
  /** Font size in px */
  size: number;
  /** Line height in px */
  lineHeight: number;
  /** Extra space after each character, in em (Tailwind's tracking-wider is 0.05) */
  tracking?: number;
  uppercase?: boolean;
}

const FALLBACK = metrics.unitsPerEm * 0.6;

/** Width in px of one line of text, drawn without kerning or ligatures */
export function measure(text: string, style: TextStyle): number {
  const table = metrics.faces[style.face] as Record<string, number>;
  const s = style.uppercase ? text.toUpperCase() : text;
  let units = 0;
  for (const ch of s) units += table[ch] ?? FALLBACK;
  return (units / metrics.unitsPerEm) * style.size + (style.tracking ?? 0) * style.size * [...s].length;
}

/**
 * A word split where a line may break inside it: after `_ . / -` and at a camelCase
 * hump, so `full_access_as_app` wraps at its underscores instead of mid-letter.
 */
export function breakParts(word: string): string[] {
  return word.split(/(?<=\w[_./-])(?=[^\s_./-])|(?<=[a-z])(?=[A-Z])/);
}

/** Width of the widest piece of a text that can't be broken */
export function longestUnbreakable(text: string | undefined, style: TextStyle): number {
  if (!text) return 0;
  return Math.max(
    0,
    ...text
      .split(/\s+/)
      .flatMap(breakParts)
      .map((p) => measure(p, style)),
  );
}

/**
 * Greedy line breaking at spaces, then at a word's seams, then (only for a piece wider
 * than the whole line) between characters. Joining the lines gives back the text with
 * its whitespace collapsed.
 */
export function wrapGreedy(text: string, width: number, style: TextStyle): string[] {
  const words = text.trim().split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let line = "";
  const fits = (s: string) => measure(s, style) <= width + 1e-6;
  const push = () => {
    if (line) lines.push(line);
    line = "";
  };
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (fits(candidate)) {
      line = candidate;
      continue;
    }
    // The word goes on a new line, broken at its seams where it is too long
    let rest = word;
    let first = true;
    while (rest) {
      const prefix = line && first ? `${line} ` : line;
      const parts = breakParts(rest);
      let take = "";
      for (const p of parts) {
        if (fits(prefix + take + p)) take += p;
        else break;
      }
      if (!take && !line) {
        // One seamless piece wider than the line: break between characters
        for (const ch of parts[0]) {
          if (fits(take + ch) || !take) take += ch;
          else break;
        }
      }
      if (!take) {
        push();
        first = false;
        continue;
      }
      line = prefix + take;
      rest = rest.slice(take.length);
      first = false;
      if (rest) push();
    }
  }
  push();
  return lines;
}

/**
 * Lines as CSS `text-wrap: balance` sets them: as many as greedy breaking needs at
 * `width`, at the narrowest width that still gives that many lines.
 */
export function wrapBalanced(text: string, width: number, style: TextStyle): string[] {
  const greedy = wrapGreedy(text, width, style);
  if (greedy.length < 2) return greedy;
  let lo = longestUnbreakable(text, style);
  let hi = width;
  if (lo >= hi) return greedy;
  for (let i = 0; i < 14; i++) {
    const mid = (lo + hi) / 2;
    if (wrapGreedy(text, mid, style).length <= greedy.length) hi = mid;
    else lo = mid;
  }
  return wrapGreedy(text, hi, style);
}

/** Whether the lines are the text, with no word lost, added or reordered */
export function sameText(lines: string[], text: string): boolean {
  return lines.join("").replace(/\s+/g, "") === text.replace(/\s+/g, "");
}
