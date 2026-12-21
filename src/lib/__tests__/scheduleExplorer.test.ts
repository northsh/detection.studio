import { describe, expect, it } from "bun:test";
import { SAMPLE, firstRunAfter, runThatFinds, safeLookback } from "@/lib/explorables/schedule";

describe("schedule explorer", () => {
  it("waits for the first run after arrival", () => {
    expect(firstRunAfter(11, 5)).toBe(15);
    expect(firstRunAfter(15, 5)).toBe(15);
  });

  it("misses an event that arrives after every window over it has run", () => {
    expect(runThatFinds({ at: 11, lag: 12 }, 5, 10)).toBeNull();
    expect(runThatFinds({ at: 11, lag: 12 }, 5, 15)).toBe(25);
  });

  it("finds every event once the look-back covers an interval plus the worst lag", () => {
    for (const interval of [1, 5, 10, 15, 30]) {
      const lookback = safeLookback(SAMPLE, interval);
      for (const e of SAMPLE) expect(runThatFinds(e, interval, lookback)).not.toBeNull();
    }
  });

  it("never finds an event in a run that starts before it arrives", () => {
    for (const interval of [5, 15])
      for (const lookback of [5, 10, 30, 60])
        for (const e of SAMPLE) {
          const run = runThatFinds(e, interval, lookback);
          if (run !== null) {
            expect(run).toBeGreaterThanOrEqual(e.at + e.lag);
            expect(run - lookback).toBeLessThanOrEqual(e.at);
          }
        }
  });
});
