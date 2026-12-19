/**
 * Base64 laid out bit by bit, for the docs' Base64 explorer: which input
 * character each bit came from, which 6-bit groups depend only on the value
 * being searched for, and so which fragment `base64offset` can search for.
 */
export const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** A byte, and who it belongs to: the value's character index, or context before (-1) or after (-2) it. */
export interface Byte {
  value: number;
  owner: number;
  /** The character the byte encodes, for labels ("h", or "\0" for UTF-16's zero byte) */
  char: string;
}

export interface Group {
  /** Index of the group's first bit */
  start: number;
  value: number;
  char: string;
  /** Distinct owners of the group's six bits */
  owners: number[];
  /** Every bit comes from the value, so the character is the same whatever surrounds it */
  stable: boolean;
}

export function encode(text: string, wide: boolean): Byte[] {
  const out: Byte[] = [];
  [...text].forEach((ch, i) => {
    const code = ch.charCodeAt(0) & 0xffff;
    if (wide) {
      out.push({ value: code & 0xff, owner: i, char: ch }, { value: code >> 8, owner: i, char: "\u0000" });
    } else {
      // Keep the explorer to one byte per character: ASCII is what attackers encode here
      out.push({ value: code & 0xff, owner: i, char: ch });
    }
  });
  return out;
}

export interface Layout {
  bytes: Byte[];
  bits: { value: 0 | 1; owner: number }[];
  groups: Group[];
  /** The characters base64offset searches for at this offset */
  fragment: string;
}

/**
 * `offset` bytes of `before` precede the value, then enough of `after` to
 * finish the last group of three bytes (at least one byte, so the edge shows).
 */
export function layout(text: string, offset: number, wide: boolean, before = "curl -s ", after = "203.0.113.7/"): Layout {
  const value = encode(text, wide);
  const pre = (offset ? encode(before, wide).slice(-offset) : []).map((b) => ({ ...b, owner: -1 }));
  const fill = (3 - ((offset + value.length) % 3)) % 3 || 3;
  const post = encode(after, wide)
    .slice(0, fill)
    .map((b) => ({ ...b, owner: -2 }));
  const bytes = [...pre, ...value, ...post];
  const bits = bytes.flatMap((b) => Array.from({ length: 8 }, (_, i) => ({ value: ((b.value >> (7 - i)) & 1) as 0 | 1, owner: b.owner })));
  const groups: Group[] = [];
  for (let start = 0; start + 6 <= bits.length; start += 6) {
    const six = bits.slice(start, start + 6);
    const v = six.reduce((acc, b) => (acc << 1) | b.value, 0);
    const owners = [...new Set(six.map((b) => b.owner))];
    groups.push({ start, value: v, char: B64[v], owners, stable: owners.every((o) => o >= 0) });
  }
  return {
    bytes,
    bits,
    groups,
    fragment: groups
      .filter((g) => g.stable)
      .map((g) => g.char)
      .join(""),
  };
}

/** The three fragments base64offset generates, one per alignment. */
export const fragments = (text: string, wide: boolean) => [0, 1, 2].map((o) => layout(text, o, wide).fragment);

/** What the plain `base64` modifier searches for: the whole value encoded once, padding included. */
export function plainBase64(text: string, wide: boolean): string {
  const bytes = encode(text, wide).map((b) => b.value);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
