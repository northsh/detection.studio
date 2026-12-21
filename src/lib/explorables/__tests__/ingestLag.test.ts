import { describe, expect, it } from "bun:test";
import { checkSvgScene } from "@northsh/diagrams/core";
import { ingestLagScene, seenBy, EVENTS } from "../ingestLag";

describe("ingest lag diagram", () => {
  for (const layout of ["wide", "phone"] as const)
    for (const mode of ["time", "index"] as const)
      it(`draws the ${layout} layout in ${mode} mode with no clipped or overlapping text`, () => {
        expect(checkSvgScene(ingestLagScene(mode, layout))).toEqual([]);
      });
  it("misses the late event over _time and catches it over _indextime", () => {
    const [a, b] = EVENTS;
    expect([seenBy(a, "time"), seenBy(b, "time")]).toEqual([15, null]);
    expect([seenBy(a, "index"), seenBy(b, "index")]).toEqual([15, 45]);
  });
});
