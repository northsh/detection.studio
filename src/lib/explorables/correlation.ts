/**
 * A value_count correlation over failed logons, for the docs' correlation
 * explorer: distinct accounts per source address within a time window, with
 * the window either sliding over every event or cut into fixed buckets.
 */
import type { SvgMark, SvgScene, SvgText } from "@northsh/diagrams/core";

export interface Failure {
  /** Minutes from the start of the hour */
  t: number;
  user: string;
}
export interface Source {
  ip: string;
  label: string;
  events: Failure[];
}

export type Windowing = "sliding" | "fixed";

export interface Best {
  /** Window start and end, in minutes */
  from: number;
  to: number;
  /** Distinct users inside it */
  count: number;
}

const distinct = (events: Failure[], from: number, to: number) => new Set(events.filter((e) => e.t >= from && e.t < to).map((e) => e.user)).size;

/** The window with the most distinct users, under either windowing. Ties keep the earliest. */
export function bestWindow(events: Failure[], span: number, windowing: Windowing, hour = 60): Best {
  const starts = windowing === "fixed" ? Array.from({ length: Math.ceil(hour / span) }, (_, k) => k * span) : events.map((e) => e.t);
  let best: Best = { from: 0, to: span, count: 0 };
  for (const from of starts) {
    const count = distinct(events, from, from + span);
    if (count > best.count) best = { from, to: from + span, count };
  }
  return best;
}

const spray = (start: number, step: number, n: number, prefix: string) =>
  Array.from({ length: n }, (_, i) => ({ t: start + i * step, user: `${prefix}${i + 1}` }));

export const SOURCES: Source[] = [
  { ip: "203.0.113.7", label: "burst spray", events: spray(24, 1, 12, "user") },
  { ip: "198.51.100.20", label: "low and slow", events: spray(2, 5, 12, "user") },
  {
    ip: "192.0.2.10",
    label: "VPN gateway",
    events: [
      { t: 6, user: "alice" },
      { t: 7, user: "alice" },
      { t: 8, user: "alice" },
      { t: 21, user: "bob" },
      { t: 22, user: "bob" },
      { t: 40, user: "carol" },
      { t: 41, user: "carol" },
      { t: 52, user: "alice" },
    ],
  },
];

const LANE_H = 86;
const TOP = 34;
/** Space left and right of the hour, in pixels */
const EDGE = 8;
/** The narrowest drawing. A smaller box scales it down. */
export const MIN_WIDTH = 300;
export const HEIGHT = TOP + SOURCES.length * LANE_H + 8;
export const clock = (t: number) => (t >= 60 ? "11:00" : `10:${String(t).padStart(2, "0")}`);

export interface Lane extends Source {
  best: Best;
  fires: boolean;
  /** Where the lane's line runs */
  y: number;
  window: { x: number; y: number; width: number; height: number };
  dots: { x: number; t: number; user: string }[];
}
export interface CorrelationScene extends SvgScene {
  texts: (SvgText & { fires?: boolean })[];
  lanes: Lane[];
  /** Fixed bucket boundaries */
  buckets: number[];
}

/** The timeline, in the pixels of the box it is drawn in */
export function correlationScene(width: number, span: number, threshold: number, windowing: Windowing): CorrelationScene {
  const x = (t: number) => EDGE + (Math.min(Math.max(t, 0), 60) / 60) * (width - 2 * EDGE);
  const texts: CorrelationScene["texts"] = [0, 15, 30, 45, 60].map((t) => ({
    text: clock(t),
    x: x(t),
    y: 14,
    anchor: t === 0 ? "start" : t === 60 ? "end" : "middle",
    size: 11,
    role: "axis",
  }));
  const marks: SvgMark[] = [];
  const lanes = SOURCES.map((s, i): Lane => {
    const top = TOP + i * LANE_H;
    const best = bestWindow(s.events, span, windowing);
    const fires = best.count >= threshold;
    const window = { x: x(best.from) + 1, y: top + 20, width: Math.max(4, x(best.to) - x(best.from) - 2), height: 34 };
    marks.push({ x: window.x, y: window.y, w: window.width, h: window.height, role: `window of ${s.ip}` });
    texts.push({ text: s.ip, x: EDGE, y: top + 10, anchor: "start", size: 12, weight: 600, mono: true, role: "source" });
    texts.push({ text: s.label, x: EDGE, y: top + 70, anchor: "start", size: 11, role: "note" });
    const verdict = `${best.count} account${best.count === 1 ? "" : "s"} ${fires ? `≥ ${threshold}, alert` : `< ${threshold}`}`;
    texts.push({ text: verdict, x: width - EDGE, y: top + 10, anchor: "end", size: 11, role: "verdict", fires });
    return { ...s, best, fires, y: top + 37, window, dots: s.events.map((e) => ({ x: x(e.t), t: e.t, user: e.user })) };
  });
  const buckets = windowing === "fixed" ? Array.from({ length: Math.floor(60 / span) + 1 }, (_, k) => x(k * span)) : [];
  return { width, height: HEIGHT, texts, marks, lanes, buckets };
}
