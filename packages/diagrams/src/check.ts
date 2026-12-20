/**
 * Invariants every scene must hold, checked at both ends of its width range. Each
 * horizontal position is linear in the width, so a constraint that holds at both
 * ends holds at every width between them.
 */
import { sameText } from "./measure";
import { BADGE, BADGE_OUT, GAP, RING, TILE, ETL_ROW } from "./layout";
import { SHAPES } from "./shapes";
import { at, type Scene, type Tile } from "./types";

interface Rect {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  what: string;
  /** The tile, band or arrow the rectangle belongs to */
  owner?: string;
}

const EPS = 0.01;
const overlaps = (a: Rect, b: Rect) => a.x1 < b.x2 - EPS && b.x1 < a.x2 - EPS && a.y1 < b.y2 - EPS && b.y1 < a.y2 - EPS;
const inside = (a: Rect, b: Rect) => a.x1 >= b.x1 - EPS && a.x2 <= b.x2 + EPS && a.y1 >= b.y1 - EPS && a.y2 <= b.y2 + EPS;

function tileRect(t: Tile, w: number): Rect {
  const r = t.accent ? RING : 0;
  const cx = at(t.cx, w);
  return { x1: cx - TILE / 2 - r, x2: cx + TILE / 2 + r, y1: t.top - r, y2: t.top + TILE + r, what: `tile ${t.id}`, owner: t.id };
}

/** The parts of a logo badge that stick out past its tile: a strip to the right and one below */
function badgeRects(t: Tile, w: number): Rect[] {
  if (!t.icon) return [];
  const tile = tileRect(t, w);
  const cx = at(t.cx, w);
  const b = { x1: cx + TILE / 2 + BADGE_OUT - BADGE, x2: cx + TILE / 2 + BADGE_OUT, y1: t.top + TILE + BADGE_OUT - BADGE, y2: t.top + TILE + BADGE_OUT };
  const out: Rect[] = [];
  if (b.x2 > tile.x2 + EPS) out.push({ x1: tile.x2, x2: b.x2, y1: b.y1, y2: b.y2, what: `badge of ${t.id}`, owner: t.id });
  if (b.y2 > tile.y2 + EPS) out.push({ x1: b.x1, x2: Math.min(b.x2, tile.x2), y1: tile.y2, y2: b.y2, what: `badge of ${t.id}`, owner: t.id });
  return out;
}

/** Rectangles that must not overlap: tiles and their badges, text lines and ETL glyphs */
function solids(scene: Scene, w: number): Rect[] {
  const out: Rect[] = scene.tiles.flatMap((t) => [tileRect(t, w), ...badgeRects(t, w)]);
  for (const b of scene.texts)
    for (const l of b.lines) {
      const x = at(l.x, w);
      out.push({ x1: x, x2: x + l.w, y1: l.y, y2: l.y + b.lineHeight, what: `${b.role} "${l.text}" of ${b.owner}`, owner: b.owner });
    }
  for (const t of scene.tiles)
    if (t.etl) {
      const x = at(t.etl.x, w);
      const n = t.etl.stages.length;
      out.push({ x1: x, x2: x + n * ETL_ROW + (n - 1) * 4, y1: t.etl.y, y2: t.etl.y + ETL_ROW, what: `etl of ${t.id}`, owner: t.id });
    }
  return out;
}

/** Problems with a scene at width w; empty when it is correct */
export function checkAt(scene: Scene, w: number): string[] {
  const errs: string[] = [];
  const canvas: Rect = { x1: 0, y1: 0, x2: w, y2: scene.height, what: "canvas" };
  const rects = solids(scene, w);

  // Every step says what it is, so its shape says the same to the reader
  for (const t of scene.tiles) if (!t.kind || !SHAPES[t.kind]) errs.push(`step "${t.step.label}" has no kind`);

  for (const r of rects) if (!inside(r, canvas)) errs.push(`${r.what} leaves the canvas at ${w}px`);
  for (let i = 0; i < rects.length; i++)
    for (let j = i + 1; j < rects.length; j++) if (overlaps(rects[i], rects[j])) errs.push(`${rects[i].what} overlaps ${rects[j].what} at ${w}px`);

  // Text: every word kept, every line inside its space
  for (const b of scene.texts) {
    if (
      !sameText(
        b.lines.map((l) => l.text),
        b.source,
      )
    )
      errs.push(`${b.role} of ${b.owner} lost text: "${b.source}"`);
    const left = at(b.left, w);
    const right = at(b.right, w);
    for (const l of b.lines) {
      const x = at(l.x, w);
      if (x < left - 0.5 || x + l.w > right + 0.5)
        errs.push(`${b.role} "${l.text}" of ${b.owner} is ${(l.w - (right - left)).toFixed(1)}px wider than its space at ${w}px`);
    }
  }

  // Strokes: inside the canvas, straight, and clear of every tile and line of text
  const strokes = scene.segments.map((s) => {
    const x1 = at(s.x1, w);
    const x2 = at(s.x2, w);
    return { x1: Math.min(x1, x2), x2: Math.max(x1, x2), y1: Math.min(s.y1, s.y2), y2: Math.max(s.y1, s.y2) };
  });
  for (const s of strokes) {
    if (s.x1 !== s.x2 && Math.abs(s.y1 - s.y2) > EPS && Math.abs(s.x2 - s.x1) > EPS) errs.push("a stroke is diagonal");
    if (s.x1 < -EPS || s.x2 > w + EPS || s.y1 < -EPS || s.y2 > scene.height + EPS) errs.push(`a stroke leaves the canvas at ${w}px`);
    if (s.x2 - s.x1 < -EPS || s.y2 - s.y1 < -EPS) errs.push("a stroke has negative length");
    for (const r of rects) {
      const hit = s.x1 < r.x2 - EPS && r.x1 < s.x2 - EPS && s.y1 < r.y2 - EPS && r.y1 < s.y2 - EPS;
      const thin =
        s.x1 === s.x2
          ? s.x1 > r.x1 + EPS && s.x1 < r.x2 - EPS && s.y1 < r.y2 - EPS && r.y1 < s.y2 - EPS
          : s.y1 > r.y1 + EPS && s.y1 < r.y2 - EPS && s.x1 < r.x2 - EPS && r.x1 < s.x2 - EPS;
      if (hit || thin) errs.push(`a stroke crosses ${r.what} at ${w}px`);
    }
  }

  // Bands hold their members and nothing else, and never touch each other
  const bandRect = (b: Scene["bands"][number]): Rect => ({ x1: at(b.left, w), x2: at(b.right, w), y1: b.top, y2: b.bottom, what: `band ${b.name}` });
  for (const b of scene.bands) {
    const br = bandRect(b);
    if (!inside(br, canvas)) errs.push(`band ${b.name} leaves the canvas at ${w}px`);
    for (const r of rects) {
      const member = !!r.owner && b.parts.includes(r.owner);
      if (member && !inside(r, br)) errs.push(`${r.what} sticks out of band ${b.name} at ${w}px`);
      if (!member && overlaps(r, br)) errs.push(`${r.what} overlaps band ${b.name} at ${w}px`);
    }
  }
  for (let i = 0; i < scene.bands.length; i++)
    for (let j = i + 1; j < scene.bands.length; j++) if (overlaps(bandRect(scene.bands[i]), bandRect(scene.bands[j]))) errs.push(`bands overlap at ${w}px`);

  errs.push(...checkLinks(scene, w));
  return errs;
}

/** Every link the flow asks for is drawn: strokes join source to target and end in a head at the target */
function checkLinks(scene: Scene, w: number): string[] {
  const errs: string[] = [];
  const tiles = new Map(scene.tiles.map((t) => [t.id, t]));
  const bandOf = (id: string) => scene.bands.find((b) => b.members.includes(id));
  // Stroke endpoints joined when they meet, or when one ends on another stroke
  const segs = scene.segments.map((s) => ({ x1: at(s.x1, w), y1: s.y1, x2: at(s.x2, w), y2: s.y2 }));
  const parent = segs.map((_, i) => i);
  const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const onSeg = (x: number, y: number, s: (typeof segs)[number]) =>
    x >= Math.min(s.x1, s.x2) - 0.5 && x <= Math.max(s.x1, s.x2) + 0.5 && y >= Math.min(s.y1, s.y2) - 0.5 && y <= Math.max(s.y1, s.y2) + 0.5;
  for (let i = 0; i < segs.length; i++)
    for (let j = 0; j < segs.length; j++)
      if (i !== j && (onSeg(segs[i].x1, segs[i].y1, segs[j]) || onSeg(segs[i].x2, segs[i].y2, segs[j]))) parent[find(i)] = find(j);

  /** Distance from a point to a tile's outer box, or to its band's edge */
  const near = (x: number, y: number, id: string, reach: number) => {
    const r = tileRect(tiles.get(id)!, w);
    const boxes = [r];
    const band = bandOf(id);
    if (band) boxes.push({ x1: at(band.left, w), x2: at(band.right, w), y1: band.top, y2: band.bottom, what: "" });
    return boxes.some((b) => x >= b.x1 - reach && x <= b.x2 + reach && y >= b.y1 - reach && y <= b.y2 + reach);
  };

  for (const { from, to } of scene.links) {
    if (!tiles.has(from) || !tiles.has(to)) {
      errs.push(`link ${from} → ${to} names a missing tile`);
      continue;
    }
    const heads = scene.heads.filter((h) => h.to === to);
    const head = heads.find((h) => near(at(h.x, w), h.y, to, GAP + 0.5));
    if (!head) {
      errs.push(`no arrowhead reaches ${to} at ${w}px`);
      continue;
    }
    const hx = at(head.x, w);
    const headSeg = segs.findIndex(
      (s) => (Math.abs(s.x2 - hx) < 0.5 && Math.abs(s.y2 - head.y) < 0.5) || (Math.abs(s.x1 - hx) < 0.5 && Math.abs(s.y1 - head.y) < 0.5),
    );
    if (headSeg < 0) {
      errs.push(`the arrowhead at ${to} ends no stroke at ${w}px`);
      continue;
    }
    const joined = segs.some(
      (s, i) => find(i) === find(headSeg) && (near(s.x1, s.y1, from, GAP + 0.5) || near(s.x2, s.y2, from, GAP + 0.5) || segTouches(s, from)),
    );
    if (!joined) errs.push(`no stroke joins ${from} to ${to} at ${w}px`);
  }
  return errs;

  function segTouches(s: (typeof segs)[number], id: string) {
    // A fan-in tick starts beside its branch's text, on the tile's centre line
    const t = tiles.get(id)!;
    const cy = t.top + TILE / 2;
    return Math.abs(s.y1 - cy) < 0.5 && Math.abs(s.y2 - cy) < 0.5 && Math.min(s.x1, s.x2) >= at(t.cx, w);
  }
}

/** Problems at both ends of the scene's width range */
export function checkScene(scene: Scene): string[] {
  const [lo, hi] = scene.range;
  return [...new Set([...checkAt(scene, lo), ...checkAt(scene, hi - 0.01)])];
}
