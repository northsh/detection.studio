import { ref } from "vue";

/**
 * Ask the editor to open a file and select the value of a YAML key in it, or
 * a line, so a quick action can drop the user straight onto the text to change.
 * Module state rather than a store: it must not survive a reload.
 */
export type RevealRequest = { fileId: string } & (
  | {
      /** The key whose value is selected (its last occurrence in the file). */
      key: string;
    }
  | {
      /** 1-based */
      line: number;
    }
);

export const revealRequest = ref<RevealRequest | null>(null);

export function reveal(fileId: string, key: string) {
  revealRequest.value = { fileId, key };
}

export function revealLine(fileId: string, line: number) {
  revealRequest.value = { fileId, line };
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Where the value of `key` sits in `text`: the last line `key: value` (or
 * `- key: value`, key optionally quoted), without quotes or an `&anchor`.
 */
export function valueRange(text: string, key: string): [number, number] | null {
  const k = escape(key);
  const re = new RegExp(`^([ \\t]*(?:-[ \\t]+)?(?:${k}|"${k}"|'${k}'):(?=[ \\t]|$)[ \\t]*(?:&\\S+[ \\t]+)?)(.*)$`, "gm");
  let found: [number, number] | null = null;
  for (const m of text.matchAll(re)) {
    const start = m.index! + m[1].length;
    // A quoted value ends at its closing quote (a `#` inside is not a comment)
    const quoted = m[2].match(/^"((?:[^"\\]|\\.)*)"/) ?? m[2].match(/^'((?:[^']|'')*)'/);
    if (quoted) {
      found = [start + 1, start + 1 + quoted[1].length];
      continue;
    }
    const value = m[2].replace(/(^|\s+)#.*$/, "").trimEnd();
    found = [start, start + value.length];
  }
  return found;
}
