/**
 * Runs a rule on the events Labs recorded while attack tests for the same
 * techniques ran. Labs publishes the events its rules matched, so an event
 * here was logged during an attack and at least one other rule caught it.
 */
import { loadLabsIndex, loadLabsTechnique, techniqueOf, type LabsEvent, type LabsIndex, type LabsTechnique, type LabsTest } from "@/lib/labs";
import type { RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";

export interface RecordedTest {
  test: LabsTest;
  /** Positions in `events` that the rule matches */
  matched: number[];
  events: LabsEvent[];
  /** Published rules that match in this recording */
  caughtBy: string[];
}

/** "attack.t1003.001" gives "T1003.001" */
export function techniquesOf(tags: unknown): string[] {
  if (!Array.isArray(tags)) return [];
  return [...new Set(tags.flatMap((t) => /^attack\.(t\d{4}(?:\.\d{3})?)$/i.exec(String(t))?.[1].toUpperCase() ?? []))];
}

/** The recorded techniques to run: a technique brings its sub-techniques, and a sub-technique only itself */
export function recordedTechniques(tags: unknown, index: LabsIndex): string[] {
  const recorded = new Set(index.tests.map((t) => techniqueOf(t.id)).filter((t): t is string => !!t));
  const found = new Set<string>();
  for (const id of techniquesOf(tags)) for (const r of recorded) if (r === id || r.startsWith(`${id}.`)) found.add(r);
  return [...found].sort();
}

/** One technique's tests with their events, and which of those the result matched */
export function splitByTest(technique: LabsTechnique, tests: LabsTest[], result: Pick<RsigmaEvalResult, "matches">): RecordedTest[] {
  const hits = new Set(result.matches.map((m) => m.index));
  return tests.flatMap((test) => {
    const detail = technique.tests[test.id];
    if (!detail) return [];
    const events = [...new Set(detail.rules.map((r) => r.event))].sort((a, b) => a - b);
    if (!events.length) return [];
    return [
      {
        test,
        events: events.map((e) => technique.events[e]),
        matched: events.flatMap((e, at) => (hits.has(e) ? [at] : [])),
        caughtBy: [...new Set(detail.rules.map((r) => technique.rules[r.id]?.title).filter(Boolean))],
      },
    ];
  });
}

const LIMIT = 6;

export async function runOnRecordings(
  tags: unknown,
  evaluate: (events: string) => Promise<RsigmaEvalResult>,
): Promise<{ techniques: string[]; tests: RecordedTest[]; error?: string }> {
  const index = await loadLabsIndex();
  const techniques = recordedTechniques(tags, index).slice(0, LIMIT);
  const tests: RecordedTest[] = [];
  for (const id of techniques) {
    const technique = await loadLabsTechnique(id);
    if (!technique.events.length) continue;
    const result = await evaluate(JSON.stringify(technique.events));
    if (result.error) return { techniques, tests: [], error: result.error };
    tests.push(
      ...splitByTest(
        technique,
        index.tests.filter((t) => techniqueOf(t.id) === id),
        result,
      ),
    );
  }
  // The tests it catches first, then those with most to catch
  return { techniques, tests: tests.sort((a, b) => b.matched.length - a.matched.length || b.events.length - a.events.length) };
}
