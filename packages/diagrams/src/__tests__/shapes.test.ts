import { describe, expect, it } from "bun:test";
import { KIND_ICONS } from "../icons";
import { KINDS, SHAPES, TONES } from "../shapes";

describe("kinds", () => {
  it("gives every kind its own icon and name", () => {
    for (const k of KINDS) expect(KIND_ICONS[k]).toBeDefined();
    expect(new Set(KINDS.map((k) => KIND_ICONS[k])).size).toBe(KINDS.length);
    expect(new Set(KINDS.map((k) => SHAPES[k].name)).size).toBe(KINDS.length);
  });

  it("puts every kind in a tone, and every tone in use, each with its own hue", () => {
    const used = new Set<string>(KINDS.map((k) => SHAPES[k].tone));
    expect([...used].sort()).toEqual(Object.keys(TONES).sort());
    expect(new Set(Object.values(TONES).map((t) => t.hue)).size).toBe(used.size);
  });
});
