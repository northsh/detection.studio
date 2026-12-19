import { describe, expect, it } from "bun:test";
import { DEVICE_INFO, LAYOUTS, STEPS, STORY, inAnyRule, inLogs, zoneAt, type DeviceKind } from "@/lib/explorables/coverage";

describe.each(Object.entries(LAYOUTS))("coverage explorer, %s layout", (_, L) => {
  it("draws every step in the zone the story gives it", () => {
    for (const s of STEPS) expect(zoneAt(L, L.steps[s.id]), s.label).toBe(s.zone);
  });
  it("puts the exclusion inside a rule", () => {
    const e = L.exclusion;
    expect(L.rules.some((c) => Math.hypot(c.cx - e.cx, c.cy - e.cy) + e.r <= c.r)).toBe(true);
  });
  it("keeps the rules inside the SIEM and every mark inside the picture", () => {
    for (const c of L.rules)
      for (const [dx, dy] of [
        [c.r, 0],
        [-c.r, 0],
        [0, c.r],
        [0, -c.r],
      ])
        expect(inLogs(L, { x: c.cx + dx, y: c.cy + dy })).toBe(true);
    const points = [...STEPS.map((s) => L.steps[s.id]), ...Object.values(L.devices)];
    for (const p of points) {
      expect(p.x).toBeGreaterThan(L.world.x);
      expect(p.x).toBeLessThan(L.world.x + L.world.width);
      expect(p.y).toBeGreaterThan(L.world.y);
      expect(p.y).toBeLessThan(L.world.y + L.world.height);
    }
  });
  it("draws logged sources inside the SIEM and the rest outside, clear of the rules and steps", () => {
    for (const k of Object.keys(DEVICE_INFO) as DeviceKind[]) {
      const d = L.devices[k];
      expect(inLogs(L, d), k).toBe(DEVICE_INFO[k].logged);
      expect(inAnyRule(L, d), k).toBe(false);
      for (const s of STEPS) expect(Math.hypot(L.steps[s.id].x - d.x, L.steps[s.id].y - d.y), `${k} near ${s.label}`).toBeGreaterThan(30);
    }
  });
});

describe("coverage story", () => {
  it("shows each kind of hiding place and ends on a catch", () => {
    expect([...new Set(STEPS.map((s) => s.zone))].sort()).toEqual(["caught", "excluded", "uncovered", "unlogged"]);
    expect(STORY.at(-1)?.focus).toBe("caught");
  });
});
