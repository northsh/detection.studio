/** Text in the explorables' drawings: nothing clipped, nothing overlapping, in every state a reader can reach. */
import { describe, expect, it } from "bun:test";
import { checkSvgScene } from "@northsh/diagrams/core";
import { correlationScene, MIN_WIDTH } from "../correlation";
import { coverageScene, LAYOUTS, STORY } from "../coverage";
import { outsideBand, PYRAMID } from "../pyramid";
import { FAILURES, threeCirclesScene, type FailureId } from "../threeCircles";

describe("explorable drawings", () => {
  for (const layout of ["wide", "tall"] as const)
    it(`coverage, ${layout}, at every step of the story`, () => {
      for (const { focus } of STORY) expect({ focus, problems: checkSvgScene(coverageScene(LAYOUTS[layout], focus)) }).toEqual({ focus, problems: [] });
    });

  it("correlation, at every slider position from the narrowest phone to a desktop", () => {
    for (const width of [MIN_WIDTH, 330, 360, 480, 640, 720])
      for (const windowing of ["fixed", "sliding"] as const)
        for (let span = 5; span <= 60; span += 5)
          for (let gte = 2; gte <= 15; gte++) {
            const problems = checkSvgScene(correlationScene(width, span, gte, windowing));
            if (problems.length) throw new Error(`${width}px, ${windowing} ${span}m, gte ${gte}: ${problems.join("; ")}`);
          }
  });

  it("pyramid, with each label inside its band", () => {
    expect(checkSvgScene(PYRAMID)).toEqual([]);
    expect(outsideBand(PYRAMID)).toEqual([]);
  });

  it("three circles, with every combination of failures", () => {
    const subsets = FAILURES.reduce<FailureId[][]>((all, f) => [...all, ...all.map((s) => [...s, f.id])], [[]]);
    for (const on of subsets) expect({ on, problems: checkSvgScene(threeCirclesScene(on)) }).toEqual({ on, problems: [] });
  });
});
