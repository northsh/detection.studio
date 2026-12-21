/**
 * A scheduled Splunk search over _time misses late events, and an _indextime
 * window catches them: two events and three runs every 15 minutes, laid out
 * as a scene (packages/diagrams svgScene) for a wide and a phone drawing.
 */
import type { SvgMark, SvgScene, SvgText } from "@northsh/diagrams/core";

export type Mode = "time" | "index";
export type Layout = "wide" | "phone";

export const RUNS = [15, 30, 45];
export const EVENTS = [
  { id: "A", time: 5, index: 6, note: "on time" },
  { id: "B", time: 8, index: 37, note: "29 min late" },
];
export const clock = (min: number) => `10:${String(min).padStart(2, "0")}`;

/** The run that sees the event, or null */
export function seenBy(e: (typeof EVENTS)[number], mode: Mode): number | null {
  for (const run of RUNS) {
    if (e.index > run) continue; // not indexed yet when the search runs
    const t = mode === "time" ? e.time : e.index;
    if (t > run - 15 && t <= run) return run;
  }
  return null;
}

interface Line {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}
export interface IngestLagScene extends SvgScene {
  /** Lanes (wide) or columns (phone), and the run rules */
  guides: Line[];
  runRules: Line[];
  windows: { x: number; y: number; w: number; h: number }[];
  events: { id: string; run: number | null; from: { x: number; y: number }; to: { x: number; y: number }; curve: string }[];
}

const DOT = 6;
const dot = (x: number, y: number, role: string): SvgMark => ({ x: x - DOT, y: y - DOT, w: 2 * DOT, h: 2 * DOT, role });

export function ingestLagScene(mode: Mode, layout: Layout): IngestLagScene {
  const texts: SvgText[] = [];
  const marks: SvgMark[] = [];
  const outcome = EVENTS.map((e) => ({ ...e, run: seenBy(e, mode) }));

  if (layout === "wide") {
    const X0 = 90;
    const PX = 13;
    const x = (min: number) => X0 + min * PX;
    const LANE = { time: 64, index: 138 };
    texts.push({ text: "_time", x: 8, y: LANE.time + 4, anchor: "start", size: 11, mono: true, role: "lane" });
    texts.push({ text: "_indextime", x: 8, y: LANE.index + 4, anchor: "start", size: 11, mono: true, role: "lane" });
    for (const m of [0, 15, 30, 45]) texts.push({ text: clock(m), x: x(m), y: 22, anchor: "middle", size: 10, mono: true, role: "axis" });
    const lane = mode === "time" ? LANE.time : LANE.index;
    const windows = RUNS.map((run) => ({ x: x(run - 15) + 2, y: lane - 16, w: 15 * PX - 4, h: 32 }));
    marks.push(...windows.map((w, i) => ({ ...w, role: `window of run ${i + 1}` })));
    for (const run of RUNS) texts.push({ text: `run ${clock(run)}`, x: x(run), y: 206, anchor: "middle", size: 11, mono: true, role: "run" });
    const events = outcome.map((e) => {
      const from = { x: x(e.time), y: LANE.time };
      const to = { x: x(e.index), y: LANE.index };
      marks.push(dot(from.x, from.y, `${e.id} at _time`), dot(to.x, to.y, `${e.id} at _indextime`));
      texts.push({ text: e.id, x: from.x, y: LANE.time - 22, anchor: "middle", size: 11, weight: 600, role: "event" });
      texts.push({ text: e.note, x: to.x + 10, y: LANE.index + 30, anchor: "start", size: 10, role: "note" });
      return { id: e.id, run: e.run, from, to, curve: `M ${from.x} ${from.y} C ${from.x} ${from.y + 40}, ${to.x} ${to.y - 40}, ${to.x} ${to.y}` };
    });
    return {
      width: 720,
      height: 230,
      texts,
      marks,
      guides: [LANE.time, LANE.index].map((y) => ({ x1: X0, x2: x(46), y1: y, y2: y })),
      runRules: RUNS.map((run) => ({ x1: x(run), x2: x(run), y1: 30, y2: 188 })),
      windows,
      events,
    };
  }

  // Phone: time runs down the page, one column per timestamp
  const Y0 = 52;
  const PY = 9;
  const y = (min: number) => Y0 + min * PY;
  const COL = { time: 120, index: 210 };
  const W = 340;
  texts.push({ text: "_time", x: COL.time, y: 24, anchor: "middle", size: 12, mono: true, role: "lane" });
  texts.push({ text: "_indextime", x: COL.index, y: 24, anchor: "middle", size: 12, mono: true, role: "lane" });
  for (const m of [0, 15, 30, 45]) texts.push({ text: clock(m), x: 8, y: y(m) + 4, anchor: "start", size: 11, mono: true, role: "axis" });
  const col = mode === "time" ? COL.time : COL.index;
  const windows = RUNS.map((run) => ({ x: col - 24, y: y(run - 15) + 2, w: 48, h: 15 * PY - 4 }));
  marks.push(...windows.map((w, i) => ({ ...w, role: `window of run ${i + 1}` })));
  for (const run of RUNS) texts.push({ text: `run ${clock(run)}`, x: W - 8, y: y(run) - 6, anchor: "end", size: 11, mono: true, role: "run" });
  const events = outcome.map((e) => {
    const from = { x: COL.time, y: y(e.time) };
    const to = { x: COL.index, y: y(e.index) };
    marks.push(dot(from.x, from.y, `${e.id} at _time`), dot(to.x, to.y, `${e.id} at _indextime`));
    texts.push({ text: e.id, x: COL.time - 32, y: from.y + 4, anchor: "end", size: 12, weight: 600, role: "event" });
    texts.push({ text: e.note, x: COL.index + 30, y: to.y + 4, anchor: "start", size: 11, role: "note" });
    return { id: e.id, run: e.run, from, to, curve: `M ${from.x} ${from.y} C ${from.x + 45} ${from.y}, ${to.x - 45} ${to.y}, ${to.x} ${to.y}` };
  });
  return {
    width: W,
    height: 476,
    texts,
    marks,
    guides: [COL.time, COL.index].map((x) => ({ x1: x, x2: x, y1: y(0), y2: y(46) })),
    runRules: RUNS.map((run) => ({ x1: 52, x2: W - 8, y1: y(run), y2: y(run) })),
    windows,
    events,
  };
}
