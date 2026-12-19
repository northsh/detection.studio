/**
 * A value_count correlation over failed logons, for the docs' correlation
 * explorer: distinct accounts per source address within a time window, with
 * the window either sliding over every event or cut into fixed buckets.
 */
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
