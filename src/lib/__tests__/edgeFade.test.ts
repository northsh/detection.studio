import { describe, expect, it } from "bun:test";
import { hiddenEdges } from "@/lib/edgeFade";

const box = (o: Partial<Record<"scrollLeft" | "scrollTop" | "scrollWidth" | "scrollHeight", number>>) => ({
  scrollLeft: 0,
  scrollTop: 0,
  scrollWidth: 300,
  scrollHeight: 200,
  clientWidth: 300,
  clientHeight: 200,
  ...o,
});

describe("hiddenEdges", () => {
  it("is empty when everything fits", () => {
    expect(hiddenEdges(box({}))).toEqual([]);
  });
  it("marks the end of a row of tabs wider than its box", () => {
    expect(hiddenEdges(box({ scrollWidth: 500 }))).toEqual(["end"]);
  });
  it("marks both sides when scrolled to the middle", () => {
    expect(hiddenEdges(box({ scrollWidth: 500, scrollLeft: 100 }))).toEqual(["start", "end"]);
  });
  it("drops the end once scrolled to it", () => {
    expect(hiddenEdges(box({ scrollWidth: 500, scrollLeft: 200 }))).toEqual(["start"]);
  });
  it("marks the bottom of a rule taller than its pane until scrolled down", () => {
    expect(hiddenEdges(box({ scrollHeight: 600 }))).toEqual(["bottom"]);
    expect(hiddenEdges(box({ scrollHeight: 600, scrollTop: 400 }))).toEqual([]);
  });
});
