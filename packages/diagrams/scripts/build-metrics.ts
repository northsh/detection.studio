/**
 * Writes src/metrics.json: the advance width of every printable character in DM Sans,
 * at the weights and styles the diagrams use, read from the same woff2 files the site
 * serves. The layout measures text with this table, so Node tests and the browser agree.
 */
import * as fontkit from "fontkit";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const dir = require.resolve("@fontsource-variable/dm-sans/package.json").replace(/package\.json$/, "files/");

const CHARS = [...Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)), "×", "é", "ü", "…", "’", "“", "”", "≥", "≤"].join("");

const FACES = { regular: ["dm-sans-latin-wght-normal.woff2", 400], semibold: ["dm-sans-latin-wght-normal.woff2", 600] } as const;
// The site loads no italic file: the browser slants the upright face, so captions measure as regular.

const out: { unitsPerEm: number; faces: Record<string, Record<string, number>> } = { unitsPerEm: 0, faces: {} };
for (const [name, [file, wght]] of Object.entries(FACES)) {
  const base = fontkit.create(readFileSync(dir + file)) as fontkit.Font;
  const font = base.getVariation({ wght });
  out.unitsPerEm = font.unitsPerEm;
  const table: Record<string, number> = {};
  for (const ch of CHARS) {
    const run = font.layout(ch, { kern: false, liga: false });
    table[ch] = run.glyphs.length ? run.positions[0].xAdvance : font.unitsPerEm / 2;
  }
  out.faces[name] = table;
}
writeFileSync(new URL("../src/metrics.json", import.meta.url), JSON.stringify(out) + "\n");
console.log("faces", Object.keys(out.faces).join(", "), "unitsPerEm", out.unitsPerEm, "W@600", out.faces.semibold.W, "W@400", out.faces.regular.W);
