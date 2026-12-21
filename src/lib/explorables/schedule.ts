import { svgTextWidth, type SvgMark, type SvgScene, type SvgText } from "@northsh/diagrams/core";

/**
 * A scheduled rule runs every `interval` minutes over the last `lookback`
 * minutes of event time. An event that arrives `lag` minutes after it
 * happened is searched only if a run that starts after its arrival still
 * reaches back to its timestamp.
 */

export interface LateEvent {
  /** Event time, minutes after the first run */
  at: number;
  /** Minutes between the event and its arrival in the SIEM */
  lag: number;
}

/** The first run that starts once the event has arrived */
export const firstRunAfter = (arrival: number, interval: number) => Math.ceil(arrival / interval) * interval;

/** The run that finds the event, or null if every run that could see it had already passed */
export function runThatFinds(e: LateEvent, interval: number, lookback: number): number | null {
  const run = firstRunAfter(e.at + e.lag, interval);
  return run - lookback <= e.at ? run : null;
}

/** The look-back that finds every event: one interval plus the worst lag */
export const safeLookback = (events: LateEvent[], interval: number) => interval + Math.max(0, ...events.map((e) => e.lag));

/** Twelve events over an hour, most on time and a few from a slow source */
export const SAMPLE: LateEvent[] = [
  { at: 2, lag: 1 },
  { at: 7, lag: 2 },
  { at: 11, lag: 12 },
  { at: 16, lag: 1 },
  { at: 21, lag: 3 },
  { at: 24, lag: 18 },
  { at: 29, lag: 2 },
  { at: 33, lag: 1 },
  { at: 38, lag: 9 },
  { at: 42, lag: 2 },
  { at: 47, lag: 25 },
  { at: 52, lag: 1 },
];

/** The explorer's drawing as a scene (packages/diagrams svgScene), checked for every slider position in its tests */
export const SCENE = { span: 90, width: 600, row: 16, top: 22 };

export function scheduleScene(interval: number, lookback: number, events: LateEvent[] = SAMPLE) {
  const { span, width: W, row, top } = SCENE;
  const x = (m: number) => (m / span) * W;
  const height = top + events.length * row + 6;
  const texts: SvgText[] = [0, 30, 60, 90].map((t) => ({
    text: `${t} min`,
    x: Math.min(x(t), W - 2),
    y: 10,
    anchor: t === 90 ? "end" : "start",
    size: 10,
    role: "axis",
  }));
  const marks: SvgMark[] = [];
  const rows = events.map((e, i) => {
    const y = top + i * row;
    const run = runThatFinds(e, interval, lookback);
    const end = x(e.at + e.lag);
    marks.push({ x: x(e.at) - 3.5, y: y - 3.5, w: 7, h: 7, role: `event ${i + 1}` });
    if (run !== null) marks.push({ x: x(run) - 2.5, y: y - 2.5, w: 5, h: 5, role: `run for event ${i + 1}` });
    else {
      const text = `missed, ${e.lag} min late`;
      const fits = end + 6 + svgTextWidth({ text, size: 10 }) <= W;
      texts.push({ text, x: fits ? end + 6 : W - 2, y: y + 3.5, anchor: fits ? "start" : "end", size: 10, role: `label of event ${i + 1}` });
    }
    return { ...e, y, run, x1: x(e.at), x2: end };
  });
  const runs = Array.from({ length: Math.floor(span / interval) + 1 }, (_, i) => x(i * interval));
  return { width: W, height, texts, marks, rows, runs, x } satisfies SvgScene & Record<string, unknown>;
}
