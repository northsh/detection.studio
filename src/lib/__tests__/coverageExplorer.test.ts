import { describe, expect, it } from "vitest";
import { DEVICES, EXCLUSION, PATH, RULES, STORY, VIEW, inAnyRule, inLogs, zoneAt } from "@/lib/explorables/coverage";

describe("coverage explorer", () => {
  it("draws every step in the zone the story gives it", () => {
    for (const step of PATH) expect(zoneAt(step.x, step.y), step.label).toBe(step.zone);
  });
  it("puts the exclusion inside a rule", () => {
    expect(RULES.some((c) => Math.hypot(c.cx - EXCLUSION.cx, c.cy - EXCLUSION.cy) + EXCLUSION.r <= c.r)).toBe(true);
  });
  it("keeps every step inside the picture", () => {
    for (const s of PATH) {
      expect(s.x).toBeGreaterThan(0);
      expect(s.x).toBeLessThan(VIEW.width);
      expect(s.y).toBeLessThan(VIEW.height);
    }
  });
  it("shows each kind of hiding place and one catch", () => {
    const zones = new Set(PATH.map((s) => s.zone));
    expect([...zones].sort()).toEqual(["caught", "excluded", "uncovered", "unlogged"]);
    expect(STORY.at(-1)?.focus).toBe("caught");
  });
  it("draws logged devices inside the SIEM and the rest outside, clear of the rules", () => {
    for (const d of DEVICES) {
      expect(inLogs(d.x, d.y), `${d.icon} at ${d.x},${d.y}`).toBe(d.logged);
      expect(inAnyRule(d.x, d.y)).toBe(false);
      for (const s of PATH) expect(Math.hypot(s.x - d.x, s.y - d.y), `${d.icon} near ${s.label}`).toBeGreaterThan(30);
    }
  });
});
