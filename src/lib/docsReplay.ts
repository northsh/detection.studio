/**
 * Replays for the docs' correlation rules. A ```json replay fence after a live
 * rule lists runs of events, each with whether the correlation should alert:
 *
 *   [{ "note": "One address tries ten accounts", "alert": true, "every": "6s",
 *      "events": [{ "_times": 10, "EventID": 4625, "TargetUserName": "user{n}" }] }]
 *
 * `every` is the time between two events, `_times` repeats an event, and {n}
 * in a value counts the repeats from 1. Each run starts with empty windows.
 * Free of path aliases, as the build imports it through docsExamples.ts.
 */
import { parseAllDocuments } from "yaml";

export type ReplayEvent = Record<string, unknown>;

export interface ReplayRun {
  /** What happens in the run */
  note: string;
  /** Whether the correlation should alert */
  alert: boolean;
  /** The events in order, each with its `@timestamp` */
  events: ReplayEvent[];
  /** Time from the first event to the last */
  seconds: number;
}

const UNITS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };

function seconds(span: unknown): number {
  const m = /^(\d+(?:\.\d+)?)([smhd])$/.exec(String(span));
  if (!m) throw new Error(`Replay: "${span}" is not a time such as "10s" or "5m"`);
  return Number(m[1]) * UNITS[m[2]];
}

/** The start of every page's replays, so that times read the same on each visit */
const START = Date.UTC(2026, 0, 15, 9, 0, 0);
const DAY = 86400;

/** Each run starts on a later day than the one before ends, so runs can also be replayed as one stream. */
export function parseReplay(text: string | undefined): ReplayRun[] {
  if (!text?.trim()) return [];
  const raw = JSON.parse(text) as { note?: string; alert?: boolean; every?: string; events?: ReplayEvent[] }[];
  let day = 0;
  return raw.map((run) => {
    if (typeof run.note !== "string" || typeof run.alert !== "boolean" || !run.events?.length)
      throw new Error("Replay: each run needs a note, an alert (true or false) and events");
    const step = seconds(run.every ?? "1s");
    const events = run.events.flatMap((event) => {
      const { _times, ...fields } = event;
      return Array.from({ length: typeof _times === "number" ? _times : 1 }, (_, n) => JSON.stringify(fields).replaceAll("{n}", String(n + 1)));
    });
    const span = step * (events.length - 1);
    const start = START + day * DAY * 1000;
    day += Math.ceil((span + 1) / DAY) + 1;
    return {
      note: run.note,
      alert: run.alert,
      events: events.map((e, i) => ({ "@timestamp": new Date(start + i * step * 1000).toISOString(), ...(JSON.parse(e) as ReplayEvent) })),
      seconds: span,
    };
  });
}

/** "4 minutes", "1 hour" */
export function duration(total: number): string {
  const [n, unit] = total >= 5400 ? [total / 3600, "hour"] : total >= 90 ? [total / 60, "minute"] : [total, "second"];
  const rounded = Math.round(n * 10) / 10;
  return `${rounded} ${unit}${rounded === 1 ? "" : "s"}`;
}

export interface CorrelationHit {
  index: number;
  rule_title: string;
  aggregated_value?: number;
  group_key?: [string, string][];
}
export interface CorrelationOutcome {
  detections: { index: number; rule_title: string }[];
  correlations: CorrelationHit[];
  error?: string | null;
}
type Correlate<R extends CorrelationOutcome> = (events: ReplayEvent[]) => R | Promise<R>;

/** Whether a correlation counts `event_type`, the matched rule's name, which Splunk output adds to each event */
export const countsRuleNames = (rule: string) => /^\s+field:\s*event_type\s*$/m.test(rule);

/** Each rule's name (its title when it has none) by title */
function ruleNames(rule: string): Map<string, string> {
  const names = new Map<string, string>();
  for (const doc of parseAllDocuments(rule)) {
    const value = doc.toJS() as { title?: string; name?: string; detection?: unknown } | null;
    if (value?.title && value.detection) names.set(value.title, value.name ?? value.title);
  }
  return names;
}

/**
 * Runs events through a correlation engine. A correlation that counts
 * `event_type` needs the matched rule's name on each event, as the Splunk
 * backend's `eval event_type=` gives it, so its events go through twice: once
 * to find which rules match, then once per match with the name filled in.
 * Indexes in the result point at the events passed in.
 */
export async function correlateEvents<R extends CorrelationOutcome>(rule: string, events: ReplayEvent[], correlate: Correlate<R>): Promise<R> {
  const first = await correlate(events);
  if (first.error || !countsRuleNames(rule)) return first;
  const names = ruleNames(rule);
  const rows = first.detections.map((d) => ({ index: d.index, event: { ...events[d.index], event_type: names.get(d.rule_title) ?? d.rule_title } }));
  const second = await correlate(rows.map((r) => r.event));
  return { ...second, detections: first.detections, correlations: second.correlations.map((c) => ({ ...c, index: rows[c.index].index })) };
}
