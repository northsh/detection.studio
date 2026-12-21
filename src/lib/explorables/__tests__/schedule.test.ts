import { describe, expect, it } from "bun:test";
import { checkSvgScene } from "@northsh/diagrams/core";
import { scheduleScene } from "../schedule";

describe("schedule explorer drawing", () => {
  it("has no clipped or overlapping text at any slider position", () => {
    const failures: string[] = [];
    for (let interval = 1; interval <= 30; interval++)
      for (let lookback = 1; lookback <= 60; lookback++) {
        const problems = checkSvgScene(scheduleScene(interval, lookback));
        if (problems.length) failures.push(`every ${interval}, look-back ${lookback}: ${problems[0]}`);
      }
    expect(failures.slice(0, 5)).toEqual([]);
  });
  it("labels every missed event", () => {
    const scene = scheduleScene(30, 1);
    expect(scene.texts.filter((t) => t.text.startsWith("missed")).length).toBe(scene.rows.filter((r) => r.run === null).length);
  });
});
