import { describe, expect, it } from "bun:test";
import { BASE, CIRCLE_LABELS, FAILURES, VIEW, circlesWith, coveragePercent, measure, regionAt, type FailureId } from "@/lib/explorables/threeCircles";

const ALL = FAILURES.map((f) => f.id);
const subsets: FailureId[][] = [[]];
for (const id of ALL) subsets.push(...subsets.map((s) => [...s, id]));

describe("three circles explorer", () => {
  it("starts with all of the coverage", () => {
    expect(coveragePercent([])).toBe(100);
  });

  it("shrinks only the circle each failure names", () => {
    for (const f of FAILURES) {
      const c = circlesWith([f.id]);
      for (const id of ["attackers", "logs", "rules"] as const) {
        if (id === f.circle) expect(c[id].r).toBeLessThan(BASE[id].r);
        else expect(c[id]).toEqual(BASE[id]);
      }
    }
  });

  it("shrinks the rule circle for a renamed field and a wide exclusion, and the log circle for a late source", () => {
    const by = Object.fromEntries(FAILURES.map((f) => [f.id, f.circle]));
    expect(by).toEqual({ renamed: "rules", exclusion: "rules", late: "logs" });
  });

  it("never grows the centre, and every extra failure shrinks it", () => {
    for (const s of subsets) for (const id of ALL.filter((x) => !s.includes(x))) expect(coveragePercent([...s, id])).toBeLessThan(coveragePercent(s));
  });

  it("keeps some coverage with every failure on, so the centre stays drawable", () => {
    const c = circlesWith(ALL);
    const centre = measure(c).centre;
    expect(centre.area).toBeGreaterThan(0);
    expect(regionAt(c, centre.centroid!)).toBe("centre");
  });

  it("puts every region label inside its region", () => {
    for (const s of subsets) {
      const c = circlesWith(s);
      for (const [region, m] of Object.entries(measure(c))) if (m.centroid) expect(regionAt(c, m.centroid)).toBe(region as never);
    }
  });

  it("keeps every circle inside the picture", () => {
    for (const c of Object.values(BASE)) {
      expect(c.cx - c.r).toBeGreaterThanOrEqual(0);
      expect(c.cx + c.r).toBeLessThanOrEqual(VIEW.width);
      expect(c.cy - c.r).toBeGreaterThan(CIRCLE_LABELS.attackers.y);
      expect(c.cy + c.r).toBeLessThan(CIRCLE_LABELS.logs.y - 10);
    }
  });

  it("gives every failure a one-line caption", () => {
    for (const f of FAILURES) {
      expect(f.caption).not.toContain("\n");
      expect(f.caption.length).toBeLessThan(160);
    }
  });
});
