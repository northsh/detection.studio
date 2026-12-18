import { ref } from "vue";

/**
 * Ask the editor to open a file and select the value of a YAML key in it, so
 * a quick action can drop the user straight onto the text to change.
 * Module state rather than a store: it must not survive a reload.
 */
export interface RevealRequest {
  fileId: string;
  /** The key whose value is selected (its last occurrence in the file). */
  key: string;
}

export const revealRequest = ref<RevealRequest | null>(null);

export function reveal(fileId: string, key: string) {
  revealRequest.value = { fileId, key };
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Where the value of `key` sits in `text`: the last line `key: value` (or
 * `- key: value`, key optionally quoted), without quotes or an `&anchor`.
 */
export function valueRange(text: string, key: string): [number, number] | null {
  const k = escape(key);
  const re = new RegExp(`^([ \\t]*(?:-[ \\t]+)?(?:${k}|"${k}"|'${k}'):[ \\t]*(?:&\\S+[ \\t]+)?)(.*)$`, "gm");
  let found: [number, number] | null = null;
  for (const m of text.matchAll(re)) {
    let start = m.index! + m[1].length;
    let value = m[2].replace(/\s+#.*$/, "").trimEnd();
    if (/^(["']).*\1$/.test(value)) {
      start += 1;
      value = value.slice(1, -1);
    }
    found = [start, start + value.length];
  }
  return found;
}
