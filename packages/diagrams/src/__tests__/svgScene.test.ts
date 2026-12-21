import { describe, expect, it } from "bun:test";
import { checkSvgScene, svgTextBox, svgTextWidth } from "../svgScene";

const text = (t: string, x: number, y: number, anchor: "start" | "middle" | "end" = "start") => ({ text: t, x, y, anchor, size: 10, role: "label" });

describe("svg scenes", () => {
  it("measures monospace text by character count", () => {
    expect(svgTextWidth({ text: "run 10:15", size: 10, mono: true })).toBeCloseTo(9 * 6.2);
  });
  it("places the box by anchor", () => {
    const w = svgTextWidth({ text: "late", size: 10 });
    expect(svgTextBox(text("late", 100, 50, "end")).x1).toBeCloseTo(100 - w);
    expect(svgTextBox(text("late", 100, 50, "middle")).x1).toBeCloseTo(100 - w / 2);
  });
  it("reports text past the edge, text over text and text over a mark", () => {
    const problems = checkSvgScene({
      width: 100,
      height: 40,
      texts: [text("missed, 25 min late", 60, 20), text("A", 10, 30), text("B", 12, 31)],
      marks: [{ x: 5, y: 22, w: 4, h: 4, role: "dot" }],
    });
    expect(problems.some((p) => p.includes("leaves"))).toBe(true);
    expect(problems.some((p) => p.includes('"A" overlaps label "B"'))).toBe(true);
    expect(problems.some((p) => p.includes("covers dot"))).toBe(false);
    expect(checkSvgScene({ width: 100, height: 40, texts: [text("A", 6, 26)], marks: [{ x: 5, y: 22, w: 4, h: 4, role: "dot" }] })).toEqual([
      'label "A" covers dot',
    ]);
  });
});
