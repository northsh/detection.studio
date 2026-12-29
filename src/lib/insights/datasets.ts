/**
 * The recorded attacks a rule can be tried on: every event Labs published for
 * the rule's log source, whichever technique the rule is tagged with.
 * src/lib/plugins/recordedEventsPlugin.ts writes the files from public/labs.
 */
import { logOf, partOf, partsFor, PARTS, reads, type LogSource, type Part } from "./logSource.ts";

type LabsEvent = Record<string, unknown>;
/** The parts of a LabsTechnique (src/lib/labs.ts) read here. The build reads this file too, outside the app's types */
interface Technique {
  events: LabsEvent[];
  tests: Record<string, { name: string; rules: { event: number; shared?: string[]; own?: boolean }[] }>;
}

export interface PartTest {
  id: string;
  name: string;
  /** Events of the whole recording, in every log */
  total: number;
  /** Positions in the part's events */
  events: number[];
  /** Those that only this test can have caused */
  own?: number[];
}
export interface EventPart {
  tests: PartTest[];
  events: LabsEvent[];
}

/** The events of every technique, split by log, each event once */
export function splitEvents(techniques: Technique[]): Record<Part, EventPart> {
  const parts = Object.fromEntries(PARTS.map((p) => [p, { tests: [], events: [] }])) as unknown as Record<Part, EventPart>;
  const seen = Object.fromEntries(PARTS.map((p) => [p, new Map<string, number>()])) as Record<Part, Map<string, number>>;
  for (const technique of techniques) {
    const places = technique.events.map((event) => {
      const part = partOf(logOf(event));
      const text = JSON.stringify(event);
      let at = seen[part].get(text);
      if (at === undefined) {
        at = parts[part].events.push(event) - 1;
        seen[part].set(text, at);
      }
      return { part, at };
    });
    for (const [id, test] of Object.entries(technique.tests)) {
      const total = new Set(test.rules.map((r) => r.event)).size;
      for (const part of PARTS) {
        const hits = test.rules.filter((r) => places[r.event]?.part === part);
        const events = [...new Set(hits.map((r) => places[r.event].at))].sort((a, b) => a - b);
        const own = [...new Set(hits.filter((r) => !r.shared?.length && !r.own).map((r) => places[r.event].at))].sort((a, b) => a - b);
        if (events.length) parts[part].tests.push({ id, name: test.name, total, events, ...(own.length && { own }) });
      }
    }
  }
  return parts;
}

export interface Dataset {
  id: string;
  name: string;
  /** Events of the whole recording */
  total: number;
  /** How many of them the rule matches */
  matched: number;
  /** The recording is of a technique the rule is tagged with */
  tagged: boolean;
}

/** `wanted` is a technique the rule names: it stands for its sub-techniques too */
const isTagged = (id: string, wanted: string[]) => wanted.some((t) => id.startsWith(`${t}-`) || id.startsWith(`${t}.`));

/**
 * The recordings with events for the rule, best first. Tests that ran in one
 * recording share events, so of several with the same ones the list keeps one:
 * a tagged one, or the one that caused them.
 */
export function rankDatasets(
  tests: (Omit<PartTest, "events" | "own"> & { events: string[]; own: string[] })[],
  hits: Set<string>,
  wanted: string[],
): Dataset[] {
  const rows = tests.map((t) => {
    const matched = t.events.filter((e) => hits.has(e));
    return {
      row: { id: t.id, name: t.name, total: t.total, matched: matched.length, tagged: isTagged(t.id, wanted) },
      same: (matched.length ? matched : t.events).join(),
      own: t.own.filter((e) => !matched.length || hits.has(e)).length,
    };
  });
  rows.sort(
    (a, b) =>
      Number(b.row.matched > 0) - Number(a.row.matched > 0) ||
      Number(b.row.tagged) - Number(a.row.tagged) ||
      b.own - a.own ||
      b.row.matched - a.row.matched ||
      b.row.total - a.row.total ||
      a.row.id.localeCompare(b.row.id, "en", { numeric: true }),
  );
  const kept = new Set<string>();
  return rows.flatMap(({ row, same }) => (kept.has(same) ? [] : (kept.add(same), [row])));
}

/** Runs the rule on every recorded event of its log source */
export async function findDatasets(
  source: LogSource,
  wanted: string[],
  load: (part: Part) => Promise<EventPart>,
  evaluate: (events: string) => Promise<{ matches: { index: number }[]; error?: string }>,
): Promise<{ datasets: Dataset[]; error?: string }> {
  const parts = await Promise.all(partsFor(source).map(async (id) => ({ id, ...(await load(id)) })));
  const events: LabsEvent[] = [];
  const keys: string[] = [];
  const readable = new Set<string>();
  for (const part of parts)
    part.events.forEach((event, at) => {
      if (!reads(source, logOf(event))) return;
      events.push(event);
      keys.push(`${part.id}${at}`);
      readable.add(`${part.id}${at}`);
    });
  if (!events.length) return { datasets: [] };
  const result = await evaluate(JSON.stringify(events));
  const tests = new Map<string, Omit<PartTest, "events" | "own"> & { events: string[]; own: string[] }>();
  for (const part of parts)
    for (const t of part.tests) {
      const of = (list: number[] = []) => list.map((e) => `${part.id}${e}`).filter((e) => readable.has(e));
      const here = of(t.events);
      if (!here.length) continue;
      const test = tests.get(t.id) ?? { id: t.id, name: t.name, total: t.total, events: [], own: [] };
      test.events.push(...here);
      test.own.push(...of(t.own));
      tests.set(t.id, test);
    }
  return { datasets: rankDatasets([...tests.values()], new Set(result.matches.map((m) => keys[m.index])), wanted), error: result.error };
}
