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
