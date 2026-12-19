/**
 * Grading the docs' test events outside a browser: each live block's events
 * carry "_expect", and a block is correct when every graded event matches
 * exactly when the page says it should. LiveDetection shows the same verdicts
 * on the page; the docs events test (src/lib/__tests__/docsEvents.test.ts)
 * runs them in CI.
 */
export interface TestEvent {
  event: Record<string, unknown>;
  /** What the page says should happen, from "_expect" */
  expect?: boolean;
  note?: string;
}

/** A ```json events fence: a JSON array, one object, or JSON Lines. */
export function parseTestEvents(text: string): TestEvent[] {
  let parsed: unknown[];
  try {
    const value = JSON.parse(text);
    parsed = Array.isArray(value) ? value : [value];
  } catch {
    parsed = text.split("\n").flatMap((l) => {
      try {
        return l.trim() ? [JSON.parse(l)] : [];
      } catch {
        return [];
      }
    });
  }
  return parsed.map((raw) => {
    const { _expect, _note, ...event } = raw as Record<string, unknown>;
    const expect = _expect === undefined ? undefined : _expect === true || _expect === "match";
    return { event, expect, note: typeof _note === "string" ? _note : undefined };
  });
}

export interface WrongEvent {
  index: number;
  expected: boolean;
  note?: string;
}

/** Graded events that don't behave as the page expects, given the indexes the rule matched. */
export function wrongEvents(tests: TestEvent[], matched: Set<number>): WrongEvent[] {
  return tests.flatMap((t, index) =>
    t.expect !== undefined && t.expect !== matched.has(index) ? [{ index, expected: t.expect, ...(t.note ? { note: t.note } : {}) }] : [],
  );
}
