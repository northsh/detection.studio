/**
 * Scenes for drawings in a fixed SVG viewBox, such as the docs' timelines and
 * explorables. Every position is in viewBox units, so one check per state
 * covers every screen width the drawing scales to.
 */
import { measure } from "./measure";

export interface SvgText {
  text: string;
  /** Anchor point; `y` is the baseline */
  x: number;
  y: number;
  anchor: "start" | "middle" | "end";
  /** Font size in viewBox units */
  size: number;
  weight?: 400 | 600;
  /** Drawn in the system monospace font */
  mono?: boolean;
  /** What the text is, for messages */
  role: string;
}

/** A drawn mark that text must not cover: a dot, a bar, a window */
export interface SvgMark {
  x: number;
  y: number;
  w: number;
  h: number;
  role: string;
}

export interface SvgScene {
  width: number;
  height: number;
  texts: SvgText[];
  marks: SvgMark[];
}

/** Widest advance of the common monospace faces (SF Mono, Menlo, Consolas, DejaVu Sans Mono), in em */
const MONO_EM = 0.62;
/** DM Sans is measured without kerning; this covers rounding in the browser */
const SLACK = 1.03;

/** Width of a text in viewBox units */
export function svgTextWidth(t: Pick<SvgText, "text" | "size" | "weight" | "mono">): number {
  if (t.mono) return [...t.text].length * MONO_EM * t.size;
  return measure(t.text, { face: t.weight === 600 ? "semibold" : "regular", size: t.size, lineHeight: t.size }) * SLACK;
}

interface Box {
  x1: number;
  x2: number;
  y1: number;
  y2: number;
  what: string;
}

/** The box a text covers: ascenders to 0.8 em above the baseline, descenders 0.25 em below */
export function svgTextBox(t: SvgText): Box {
  const w = svgTextWidth(t);
  const x1 = t.anchor === "start" ? t.x : t.anchor === "end" ? t.x - w : t.x - w / 2;
  return { x1, x2: x1 + w, y1: t.y - 0.8 * t.size, y2: t.y + 0.25 * t.size, what: `${t.role} "${t.text}"` };
}

const EPS = 0.01;
const overlaps = (a: Box, b: Box) => a.x1 < b.x2 - EPS && b.x1 < a.x2 - EPS && a.y1 < b.y2 - EPS && b.y1 < a.y2 - EPS;

/** Problems with a scene: text outside the viewBox, text over text, text over a mark. Empty when it is correct. */
export function checkSvgScene(scene: SvgScene): string[] {
  const problems: string[] = [];
  const texts = scene.texts.map(svgTextBox);
  for (const t of texts)
    if (t.x1 < -EPS || t.y1 < -EPS || t.x2 > scene.width + EPS || t.y2 > scene.height + EPS)
      problems.push(`${t.what} leaves the ${scene.width}×${scene.height} drawing`);
  for (let i = 0; i < texts.length; i++)
    for (let j = i + 1; j < texts.length; j++) if (overlaps(texts[i], texts[j])) problems.push(`${texts[i].what} overlaps ${texts[j].what}`);
  for (const t of texts)
    for (const m of scene.marks) {
      const box = { x1: m.x, x2: m.x + m.w, y1: m.y, y2: m.y + m.h, what: m.role };
      if (overlaps(t, box)) problems.push(`${t.what} covers ${m.role}`);
    }
  return problems;
}
