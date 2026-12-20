/**
 * Lays a flow out as a scene: every tile, text line, stroke, arrowhead and band with
 * its position. Two layouts exist. "row" reads left to right and is used where every
 * word fits its column. "rail" reads down the left edge and fits any width. Each scene
 * covers a range of widths and is broken into lines for the narrowest of them, so a
 * page can draw every scene and let container queries show the one for its width.
 */
import { groupIcon, stepIcon } from "./icons";
import { longestUnbreakable, measure, wrapBalanced, type TextStyle } from "./measure";
import {
  at,
  plus,
  px,
  type Band,
  type Cell,
  type FlowStep,
  type Head,
  type Scene,
  type Segment,
  type TextBlock,
  type TextRole,
  type Tile,
  type X,
} from "./types";

export const STYLE: Record<TextRole, TextStyle> = {
  label: { face: "semibold", size: 13, lineHeight: 16.25 },
  sub: { face: "regular", size: 12, lineHeight: 16.5 },
  via: { face: "regular", size: 11, lineHeight: 13.75 },
  band: { face: "semibold", size: 11, lineHeight: 16, tracking: 0.05, uppercase: true },
};

export const TILE = 40;
/** The accent ring's reach outside the tile */
export const RING = 5;
/** Space between an arrow's ends and the tiles it joins */
export const GAP = 6;
export const ETL_ROW = 14;
export const BAND_ICON = 14;

/** Width buckets: a row scene is valid from its bucket's width up to the next one */
export const ROW_WIDTHS = [460, 580, 684] as const;
export const RAIL_WIDTHS = [240, 320] as const;
/** Widest drawing a scene is checked at */
export const MAX_WIDTH = 1000;

/** Limits on wrapped text, beyond which a row is too cramped and the rail is used */
const MAX_LABEL_LINES = 3;
const MAX_SUB_LINES = 4;

interface Seg {
  kind: "single" | "band" | "branches";
  steps: { step: FlowStep; index: number }[];
  group?: string;
}

/** Consecutive steps that share a group, single steps, and fan-outs */
export function segmentsOf(steps: FlowStep[]): Seg[] {
  const out: Seg[] = [];
  steps.forEach((step, index) => {
    const last = out[out.length - 1];
    if (step.branches?.length) out.push({ kind: "branches", steps: [{ step, index }] });
    else if (step.group && last?.kind === "band" && last.group === step.group) last.steps.push({ step, index });
    else if (step.group) out.push({ kind: "band", group: step.group, steps: [{ step, index }] });
    else out.push({ kind: "single", steps: [{ step, index }] });
  });
  return out;
}

const tileOuter = (accent: boolean) => (accent ? RING : 0);
const mid = (a: X, b: X): X => ({ p: (a.p + b.p) / 2, o: (a.o + b.o) / 2 });

/** Text lines placed in [left, right], centred or left-aligned, starting at top */
function block(role: TextRole, owner: string, source: string, left: X, right: X, top: number, wrapWidth: number, align: "left" | "center"): TextBlock {
  const style = STYLE[role];
  const texts = wrapBalanced(source, wrapWidth, style);
  const centre = mid(left, right);
  return {
    role,
    owner,
    source,
    left,
    right,
    align,
    lineHeight: style.lineHeight,
    lines: texts.map((text, i) => {
      const w = measure(text, style);
      return { text, w, y: top + i * style.lineHeight, x: align === "center" ? plus(centre, -w / 2) : left };
    }),
  };
}

const blockHeight = (b?: TextBlock) => (b ? b.lines.length * b.lineHeight : 0);

/** A step's label, sub line and ETL glyphs; returns their bottom */
function stepText(scene: Scene, tile: Tile, left: X, right: X, top: number, wrapWidth: number, align: "left" | "center"): number {
  const { step } = tile;
  const label = block("label", tile.id, step.label, left, right, top, wrapWidth, align);
  scene.texts.push(label);
  let bottom = top + blockHeight(label);
  if (step.sub) {
    const sub = block("sub", tile.id, step.sub, left, right, bottom + 2, wrapWidth, align);
    scene.texts.push(sub);
    bottom += 2 + blockHeight(sub);
  }
  if (step.etl?.length) {
    const w = step.etl.length * ETL_ROW + (step.etl.length - 1) * 4;
    tile.etl = { stages: [...step.etl], x: align === "center" ? plus(mid(left, right), -w / 2) : left, y: bottom + 4 };
    bottom += 4 + ETL_ROW;
  }
  return bottom;
}

/** Height a step's text takes when wrapped at `width` */
function textHeight(step: FlowStep, width: number): number {
  let h = wrapBalanced(step.label, width, STYLE.label).length * STYLE.label.lineHeight;
  if (step.sub) h += 2 + wrapBalanced(step.sub, width, STYLE.sub).length * STYLE.sub.lineHeight;
  if (step.etl?.length) h += 4 + ETL_ROW;
  return h;
}

/** Whether a step's words fit `width` without breaking inside one, in few enough lines */
function fitsWidth(step: FlowStep, width: number): boolean {
  if (width < TILE) return false;
  if (longestUnbreakable(step.label, STYLE.label) > width || longestUnbreakable(step.sub, STYLE.sub) > width) return false;
  if (wrapBalanced(step.label, width, STYLE.label).length > MAX_LABEL_LINES) return false;
  return !step.sub || wrapBalanced(step.sub, width, STYLE.sub).length <= MAX_SUB_LINES;
}

function newTile(id: string, step: FlowStep, cx: X, top: number): Tile {
  return { id, step, cx, top, accent: !!step.accent, icon: stepIcon(step), etl: null };
}

const emptyScene = (layout: Scene["layout"], range: [number, number]): Scene => ({
  layout,
  range,
  height: 0,
  tiles: [],
  texts: [],
  segments: [],
  heads: [],
  bands: [],
  cells: [],
  links: [],
});

/** Width of the arrow between two columns, wide enough for its caption's words */
function linkWidth(via?: string): number {
  if (!via) return 48;
  const longest = longestUnbreakable(via, STYLE.via);
  return Math.max(longest + 8, Math.min(112, Math.max(56, measure(via, STYLE.via) / 2 + 12)));
}

/** Tiles an arrow leaves from and arrives at, for each segment */
function ends(seg: Seg, si: number): { entry: string[]; exit: string[] } {
  if (seg.kind === "branches") {
    const ids = seg.steps[0].step.branches!.map((_, bi) => `s${seg.steps[0].index}.${bi}`);
    return { entry: ids, exit: ids };
  }
  void si;
  return { entry: [`s${seg.steps[0].index}`], exit: [`s${seg.steps[seg.steps.length - 1].index}`] };
}

function linksOf(segs: Seg[]): Scene["links"] {
  const links: Scene["links"] = [];
  segs.forEach((seg, si) => {
    if (si > 0) {
      const from = ends(segs[si - 1], si - 1).exit;
      const to = ends(seg, si).entry;
      for (const f of from) for (const t of to) links.push({ from: f, to: t });
    }
    if (seg.kind === "band") for (let i = 1; i < seg.steps.length; i++) links.push({ from: `s${seg.steps[i - 1].index}`, to: `s${seg.steps[i].index}` });
  });
  return links;
}

/* ---------------------------------------------------------------- row ---- */

const BRANCH_TEXT = 68; // spine, tick, tile and gap before a fan-out row's text
const BRANCH_TAIL = 16; // room on the right for a fan-in's ticks and spine
const BAND_PAD = 12;
const BRANCH_GAP = 12;

/** The left-to-right scene for drawings from `lo` to `hi` px wide, or null where a word would not fit */
export function rowScene(steps: FlowStep[], lo: number, hi: number): Scene | null {
  const segs = segmentsOf(steps);
  // Column shares: a step takes 1, a fan-out 1.3. Arrows and band padding are fixed.
  let shares = 0;
  let fixed = 0;
  const outerLinks = segs.map((seg, si) => (si > 0 ? linkWidth(seg.steps[0].step.via) : 0));
  const innerLinks = segs.map((seg) => (seg.kind === "band" ? seg.steps.map((s, i) => (i > 0 ? linkWidth(s.step.via) : 0)) : []));
  for (const [si, seg] of segs.entries()) {
    fixed += outerLinks[si];
    if (seg.kind === "branches") shares += 1.3;
    else shares += seg.steps.length;
    if (seg.kind === "band") fixed += 2 * BAND_PAD + innerLinks[si].reduce((a, b) => a + b, 0);
  }
  const col: X = { p: 1 / shares, o: -fixed / shares };
  const colLo = at(col, lo);
  const branchCol: X = { p: col.p * 1.3, o: col.o * 1.3 };

  // Every word must fit its column at the narrowest width
  for (const [si, seg] of segs.entries()) {
    if (seg.kind === "branches") {
      const tail = si < segs.length - 1 ? BRANCH_TAIL : 0;
      const w = 1.3 * colLo - BRANCH_TEXT - tail;
      if (!seg.steps[0].step.branches!.every((b) => fitsWidth(b, w))) return null;
    } else if (!seg.steps.every((s) => fitsWidth(s.step, colLo - 4))) return null;
  }

  const scene = emptyScene("row", [lo, hi]);
  scene.links = linksOf(segs);

  // The arrows run through the tiles' centres, on one line Y. Find the lowest Y
  // that leaves room above for every caption, band header and fan-out.
  const viaH = (via: string | undefined, width: number) => (via ? wrapBalanced(via, width - 4, STYLE.via).length * STYLE.via.lineHeight : 0);
  let Y = TILE / 2 + RING;
  const bandHeader = new Map<number, number>();
  for (const [si, seg] of segs.entries()) {
    if (si > 0) Y = Math.max(Y, viaH(seg.steps[0].step.via, outerLinks[si]) + 5);
    if (seg.kind === "band") {
      const bandW = seg.steps.length * colLo + innerLinks[si].reduce((a, b) => a + b, 0) + 2 * BAND_PAD;
      const header = wrapBalanced(seg.group!, bandW - 2 * BAND_PAD - BAND_ICON - 6, STYLE.band).length * STYLE.band.lineHeight;
      bandHeader.set(si, header);
      const anyAccent = seg.steps.some((s) => s.step.accent);
      Y = Math.max(Y, 8 + header + 16 + TILE / 2 + (anyAccent ? RING : 0));
      for (const [i, s] of seg.steps.entries()) if (i > 0) Y = Math.max(Y, 8 + header + 2 + viaH(s.step.via, innerLinks[si][i]) + 5);
    }
    if (seg.kind === "branches") {
      const wrapW = 1.3 * colLo - BRANCH_TEXT - (si < segs.length - 1 ? BRANCH_TAIL : 0);
      const rows = seg.steps[0].step.branches!.map((b) => Math.max(TILE + 2 * tileOuter(!!b.accent), textHeight(b, wrapW)));
      const span = rows.reduce((a, h) => a + h, 0) + BRANCH_GAP * (rows.length - 1) - rows[0] / 2 - rows[rows.length - 1] / 2;
      Y = Math.max(Y, span / 2 + rows[0] / 2);
    }
  }
  const tileTop = Y - TILE / 2;
  let bottom = 0;
  let cursor: X = px(0);
  /** Where the previous segment's arrow leaves from: an x and, for a fan-in, no gap */
  let from: { x: X; gap: boolean } | null = null;

  const arrowTo = (tile: Tile, x2: X) => {
    if (!from) return;
    const x1 = from.gap ? plus(from.x, GAP) : from.x;
    scene.segments.push({ x1, y1: Y, x2, y2: Y });
    scene.heads.push({ x: x2, y: Y, dir: "right", to: tile.id });
  };
  const tileLeft = (t: Tile) => plus(t.cx, -TILE / 2 - tileOuter(t.accent));
  const tileRight = (t: Tile) => plus(t.cx, TILE / 2 + tileOuter(t.accent));
  const addCol = (x: X, w: X): X => ({ p: x.p + w.p, o: x.o + w.o });

  for (const [si, seg] of segs.entries()) {
    if (si > 0) {
      const link = outerLinks[si];
      const via = seg.steps[0].step.via;
      if (via) scene.texts.push(viaBlock(seg.steps[0].step.via!, `link${si}`, cursor, plus(cursor, link), Y));
      cursor = plus(cursor, link);
    }
    if (seg.kind === "single") {
      const { step, index } = seg.steps[0];
      const right = addCol(cursor, col);
      const tile = newTile(`s${index}`, step, mid(cursor, right), tileTop);
      arrowTo(tile, plus(tileLeft(tile), -GAP));
      scene.tiles.push(tile);
      bottom = Math.max(bottom, stepText(scene, tile, plus(cursor, 2), plus(right, -2), tileTop + TILE + 8 + tileOuter(tile.accent), colLo - 4, "center"));
      from = { x: tileRight(tile), gap: true };
      cursor = right;
    } else if (seg.kind === "band") {
      const header = bandHeader.get(si)!;
      const left = cursor;
      let inner = plus(cursor, BAND_PAD);
      const members: string[] = [];
      let bandTop = tileTop - 16 - header - 8 - (seg.steps.some((s) => s.step.accent) ? RING : 0);
      let memberBottom = 0;
      for (const [i, { step, index }] of seg.steps.entries()) {
        if (i > 0) {
          const link = innerLinks[si][i];
          if (step.via) {
            const v = viaBlock(step.via, `link${si}.${i}`, inner, plus(inner, link), Y);
            bandTop = Math.min(bandTop, v.lines[0].y - 2 - header - 8);
            scene.texts.push(v);
          }
          inner = plus(inner, link);
        }
        const right = addCol(inner, col);
        const tile = newTile(`s${index}`, step, mid(inner, right), tileTop);
        arrowTo(tile, plus(tileLeft(tile), -GAP));
        scene.tiles.push(tile);
        members.push(tile.id);
        memberBottom = Math.max(
          memberBottom,
          stepText(scene, tile, plus(inner, 2), plus(right, -2), tileTop + TILE + 8 + tileOuter(tile.accent), colLo - 4, "center"),
        );
        from = { x: tileRight(tile), gap: true };
        inner = right;
      }
      const right = plus(inner, BAND_PAD);
      const parts = [...members, `band${si}`, ...seg.steps.map((s, i) => (i > 0 && s.step.via ? `link${si}.${i}` : "")).filter(Boolean)];
      const band: Band = { name: seg.group!, icon: groupIcon(seg.group!), left, right, top: bandTop, bottom: memberBottom + BAND_PAD, members, parts };
      scene.bands.push(band);
      scene.texts.push(
        block(
          "band",
          `band${si}`,
          seg.group!,
          plus(left, BAND_PAD + BAND_ICON + 6),
          plus(right, -BAND_PAD),
          bandTop + 8,
          at(right, lo) - at(left, lo) - 2 * BAND_PAD - BAND_ICON - 6,
          "left",
        ),
      );
      bottom = Math.max(bottom, band.bottom);
      cursor = right;
    } else {
      const { step, index } = seg.steps[0];
      const branches = step.branches!;
      const right = addCol(cursor, branchCol);
      const hasIn = si > 0;
      const hasOut = si < segs.length - 1;
      const wrapW = 1.3 * colLo - BRANCH_TEXT - (hasOut ? BRANCH_TAIL : 0);
      const rows = branches.map((b) => Math.max(TILE + 2 * tileOuter(!!b.accent), textHeight(b, wrapW)));
      const firstCentre = Y - (rows.reduce((a, h) => a + h, 0) + BRANCH_GAP * (rows.length - 1) - rows[0] / 2 - rows[rows.length - 1] / 2) / 2;
      let top = firstCentre - rows[0] / 2;
      const centres: number[] = [];
      const textEnds: X[] = [];
      for (const [bi, b] of branches.entries()) {
        const centre = top + rows[bi] / 2;
        centres.push(centre);
        const tile = newTile(`s${index}.${bi}`, b, plus(cursor, 16 + tileOuter(!!b.accent) + TILE / 2), centre - TILE / 2);
        scene.tiles.push(tile);
        const th = textHeight(b, wrapW);
        const textTop = centre - Math.min(th, rows[bi]) / 2;
        const textLeft = plus(cursor, BRANCH_TEXT);
        const end = stepText(scene, tile, textLeft, plus(right, hasOut ? -BRANCH_TAIL : 0), textTop, wrapW, "left");
        bottom = Math.max(bottom, end, centre + TILE / 2 + tileOuter(tile.accent));
        const widest = Math.max(
          ...scene.texts.filter((t) => t.owner === tile.id).flatMap((t) => t.lines.map((l) => l.w)),
          tile.etl ? tile.etl.stages.length * 18 : 0,
        );
        textEnds.push(plus(textLeft, widest + 6));
        if (hasIn) {
          const tip = plus(tileLeft(tile), -2);
          scene.segments.push({ x1: cursor, y1: centre, x2: tip, y2: centre });
          scene.heads.push({ x: tip, y: centre, dir: "right", to: tile.id });
        }
        top += rows[bi] + BRANCH_GAP;
      }
      if (hasIn) {
        if (from) scene.segments.push({ x1: from.gap ? plus(from.x, GAP) : from.x, y1: Y, x2: cursor, y2: Y });
        if (centres.length > 1) scene.segments.push({ x1: cursor, y1: centres[0], x2: cursor, y2: centres[centres.length - 1] });
      }
      if (hasOut) {
        for (const [bi, c] of centres.entries()) scene.segments.push({ x1: textEnds[bi], y1: c, x2: right, y2: c });
        if (centres.length > 1) scene.segments.push({ x1: right, y1: centres[0], x2: right, y2: centres[centres.length - 1] });
        from = { x: right, gap: false };
      }
      cursor = right;
    }
  }
  scene.height = Math.ceil(Math.max(bottom, ...scene.bands.map((b) => b.bottom)) + 2);
  return scene;
}

function viaBlock(via: string, owner: string, left: X, right: X, y: number): TextBlock {
  const width = Math.max(1, at({ p: right.p - left.p, o: right.o - left.o }, 0) || 0);
  const b = block("via", owner, via, plus(left, 2), plus(right, -2), 0, width - 4, "center");
  const h = blockHeight(b);
  for (const l of b.lines) l.y += y - 5 - h;
  return b;
}

/* --------------------------------------------------------------- rail ---- */

const RAIL_X = 12; // tile left
const RAIL_LINE = RAIL_X + TILE / 2; // the rail's stroke, under the tiles' centres
const RAIL_TEXT = RAIL_X + TILE + 12;
const RAIL_VIA = RAIL_LINE + 12;
const TREE_TILE = RAIL_LINE + 16;
const TREE_TEXT = TREE_TILE + TILE + 12;
const RIGHT: X = { p: 1, o: 0 };

/** Whether a final fan-out on the rail splits into side-by-side cells at width `lo` */
export function railSplits(branches: FlowStep[], lo: number): boolean {
  const n = branches.length;
  if (n < 2 || n > 3) return false;
  const cell = (lo - 2 * RAIL_X - 8 * (n - 1)) / n - 12;
  return branches.every((b) => fitsWidth(b, cell));
}

/** The top-to-bottom scene for drawings from `lo` to `hi` px wide */
export function railScene(steps: FlowStep[], lo: number, hi: number): Scene {
  const segs = segmentsOf(steps);
  const scene = emptyScene("rail", [lo, hi]);
  scene.links = linksOf(segs);
  let y = 0;
  /** Where the arrow into the next segment starts, and the lowest point drawn so far */
  let exit: { x: X; y: number } | null = null;
  let content = 0;

  /** The arrow from the previous segment's exit, with its caption; returns where it ends */
  const railLink = (via: string | undefined, owner: string): number => {
    if (!exit) return y;
    const start = exit.y + GAP;
    let end = Math.max(start + 18, content + 8);
    if (via) {
      const b = block("via", owner, via, px(RAIL_VIA), RIGHT, 0, lo - RAIL_VIA, "left");
      const h = blockHeight(b);
      const top = Math.max(content, exit.y) + 6;
      for (const l of b.lines) l.y += top;
      scene.texts.push(b);
      end = Math.max(end, top + h + 6, start + 36);
    }
    scene.segments.push({ x1: px(RAIL_LINE), y1: start, x2: px(RAIL_LINE), y2: end });
    return end;
  };

  const placeStep = (step: FlowStep, index: number, top: number, textLeft: number, textRight: X, tileX: number): Tile => {
    const ring = tileOuter(!!step.accent);
    const tile = newTile(`s${index}`, step, px(tileX + TILE / 2), top + ring);
    scene.tiles.push(tile);
    const wrapW = at(textRight, lo) - textLeft;
    const th = textHeight(step, wrapW);
    const textTop = tile.top + Math.max(0, (TILE - th) / 2);
    const end = stepText(scene, tile, px(textLeft), textRight, textTop, wrapW, "left");
    content = Math.max(content, end, tile.top + TILE + ring);
    return tile;
  };

  for (const [si, seg] of segs.entries()) {
    const firstVia = seg.steps[0].step.via;
    if (seg.kind === "single") {
      const { step, index } = seg.steps[0];
      const end = railLink(firstVia, `link${si}`);
      const top = exit ? end + GAP : 0;
      const tile = placeStep(step, index, top, RAIL_TEXT, RIGHT, RAIL_X);
      if (exit) scene.heads.push({ x: px(RAIL_LINE), y: end, dir: "down", to: tile.id });
      exit = { x: px(RAIL_LINE), y: tile.top + TILE + tileOuter(tile.accent) };
    } else if (seg.kind === "band") {
      const end = railLink(firstVia, `link${si}`);
      const bandTop = exit ? end + GAP : 0;
      if (exit) scene.heads.push({ x: px(RAIL_LINE), y: end, dir: "down", to: `s${seg.steps[0].index}` });
      const header = block(
        "band",
        `band${si}`,
        seg.group!,
        px(RAIL_X + BAND_ICON + 6),
        plus(RIGHT, -BAND_PAD),
        bandTop + 8,
        lo - RAIL_X - BAND_ICON - 6 - BAND_PAD,
        "left",
      );
      scene.texts.push(header);
      content = bandTop + 8 + blockHeight(header);
      exit = null;
      const members: string[] = [];
      let top = content + 8;
      for (const [i, { step, index }] of seg.steps.entries()) {
        if (i > 0) {
          const end2 = railLink(step.via, `link${si}.${i}`);
          top = end2 + GAP;
          scene.heads.push({ x: px(RAIL_LINE), y: end2, dir: "down", to: `s${index}` });
        }
        const tile = placeStep(step, index, top, RAIL_TEXT, plus(RIGHT, -BAND_PAD), RAIL_X);
        members.push(tile.id);
        exit = { x: px(RAIL_LINE), y: tile.top + TILE + tileOuter(tile.accent) };
      }
      const parts = [...members, `band${si}`, ...seg.steps.map((s, i) => (i > 0 && s.step.via ? `link${si}.${i}` : "")).filter(Boolean)];
      const band: Band = { name: seg.group!, icon: groupIcon(seg.group!), left: px(0), right: RIGHT, top: bandTop, bottom: content + BAND_PAD, members, parts };
      scene.bands.push(band);
      content = band.bottom;
      exit = { x: px(RAIL_LINE), y: band.bottom };
    } else {
      const { step, index } = seg.steps[0];
      const branches = step.branches!;
      const hasIn = !!exit;
      const hasOut = si < segs.length - 1;
      const end = railLink(firstVia, `link${si}`);
      if (hasIn && !hasOut && railSplits(branches, lo)) {
        // A crossbar, a drop into each cell, and the cells side by side
        const n = branches.length;
        const cellW: X = { p: 1 / n, o: (-2 * RAIL_X - 8 * (n - 1)) / n };
        const cellLeft = (i: number): X => ({ p: cellW.p * i, o: RAIL_X + i * (cellW.o + 8) });
        const centres = branches.map((_, i) => plus(cellLeft(i), 0)).map((l) => ({ p: l.p + cellW.p / 2, o: l.o + cellW.o / 2 }));
        const bar = end;
        scene.segments.push({ x1: px(RAIL_LINE), y1: bar, x2: centres[n - 1], y2: bar });
        let cellsBottom = 0;
        const cellTop = bar + 10;
        for (const [bi, b] of branches.entries()) {
          const ring = tileOuter(!!b.accent);
          const tile = newTile(`s${index}.${bi}`, b, centres[bi], bar + 20 + ring);
          scene.tiles.push(tile);
          scene.segments.push({ x1: centres[bi], y1: bar, x2: centres[bi], y2: tile.top - ring - 2 });
          scene.heads.push({ x: centres[bi], y: tile.top - ring - 2, dir: "down", to: tile.id });
          const left = plus(cellLeft(bi), 6);
          const right: X = { p: cellLeft(bi).p + cellW.p, o: cellLeft(bi).o + cellW.o - 6 };
          const textBottom = stepText(scene, tile, left, right, tile.top + TILE + ring + 8, at(right, lo) - at(left, lo), "center");
          cellsBottom = Math.max(cellsBottom, textBottom + 10);
        }
        for (const [bi] of branches.entries())
          scene.cells.push({ left: cellLeft(bi), right: { p: cellLeft(bi).p + cellW.p, o: cellLeft(bi).o + cellW.o }, top: cellTop, bottom: cellsBottom });
        content = cellsBottom;
        exit = null;
      } else {
        // A tree: a spine down the rail's line, a tick into each tile
        let top = hasIn ? end : 0;
        const centres: number[] = [];
        for (const [bi, b] of branches.entries()) {
          const ring = tileOuter(!!b.accent);
          const tile = newTile(`s${index}.${bi}`, b, px(TREE_TILE + ring + TILE / 2), top + ring);
          scene.tiles.push(tile);
          const wrapW = lo - TREE_TEXT;
          const th = textHeight(b, wrapW);
          const textTop = tile.top + Math.max(0, (TILE - th) / 2);
          const bottom = stepText(scene, tile, px(TREE_TEXT), RIGHT, textTop, wrapW, "left");
          const centre = tile.top + TILE / 2;
          centres.push(centre);
          const tip = px(TREE_TILE - 2);
          scene.segments.push({ x1: px(RAIL_LINE), y1: centre, x2: tip, y2: centre });
          if (hasIn) scene.heads.push({ x: tip, y: centre, dir: "right", to: tile.id });
          content = Math.max(bottom, tile.top + TILE + ring);
          top = content + 8;
        }
        const spineTop = hasIn ? end : centres[0];
        const spineBottom = hasOut ? content : centres[centres.length - 1];
        if (spineBottom > spineTop) scene.segments.push({ x1: px(RAIL_LINE), y1: spineTop, x2: px(RAIL_LINE), y2: spineBottom });
        exit = hasOut ? { x: px(RAIL_LINE), y: content - GAP } : null;
      }
    }
  }
  scene.height = Math.ceil(content + 2);
  return scene;
}

/** Every scene a flow needs: rails for phones, rows from the narrowest width they fit */
export function layoutFlow(steps: FlowStep[]): Scene[] {
  const scenes: Scene[] = [];
  const rows: Scene[] = [];
  for (const [i, w] of ROW_WIDTHS.entries()) {
    const s = rowScene(steps, w, ROW_WIDTHS[i + 1] ?? MAX_WIDTH);
    if (s) rows.push(s);
  }
  const railEnd = rows[0]?.range[0] ?? MAX_WIDTH;
  for (const [i, w] of RAIL_WIDTHS.entries()) {
    if (w >= railEnd) break;
    scenes.push(railScene(steps, w, Math.min(RAIL_WIDTHS[i + 1] ?? railEnd, railEnd)));
  }
  // A long flow reads down the rail at every width
  if (!rows.length) scenes[scenes.length - 1].range[1] = MAX_WIDTH;
  return [...scenes, ...rows];
}

export type { Cell, Head, Segment };
