import { describe, expect, it } from "bun:test";
import { KINDS, SHAPES } from "../shapes";

describe("shapes", () => {
  it("gives every kind its own outline and name", () => {
    expect(new Set(KINDS.map((k) => SHAPES[k].d)).size).toBe(KINDS.length);
    expect(new Set(KINDS.map((k) => SHAPES[k].name)).size).toBe(KINDS.length);
  });

  it("keeps every outline inside the 40 by 40 tile", () => {
    for (const k of KINDS) {
      const numbers = SHAPES[k].d.match(/-?\d+(\.\d+)?/g)!.map(Number);
      // Arc commands carry radii and flags; absolute coordinates sit in 0..40
      for (const n of numbers) (expect(n).toBeGreaterThanOrEqual(0), expect(n).toBeLessThanOrEqual(40));
    }
  });
});
