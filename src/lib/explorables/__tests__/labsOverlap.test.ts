import { describe, expect, it } from "bun:test";
import { FLOORS, fixKinds, fixedRules, openWork, ruleSets, tacticRows, testFunnel } from "../labsOverlap";
import { layoutSankey } from "../sankey";

describe("Labs and SigmaHQ", () => {
  it("keeps every recorded test in one outcome, at each level and source", () => {
    for (const { value } of FLOORS) {
      for (const source of ["all", "atomic", "labs"] as const) {
        const { found, recorded } = testFunnel(source, value);
        expect(Object.values(found).reduce((a, b) => a + b, 0)).toBe(recorded);
      }
      expect(testFunnel("all", value).waiting).toBe(openWork.tests);
    }
    expect(testFunnel("atomic", "any").recorded + testFunnel("labs", "any").recorded).toBe(testFunnel("all", "any").recorded);
  });

  it("counts every rule of both sets once, in total and by platform", () => {
    const { sides, platforms } = ruleSets();
    for (const side of ["sigmahq", "labs"] as const) {
      const { total, only, partly, same } = sides[side];
      expect(only + partly + same).toBe(total);
      expect(platforms.reduce((t, p) => t + p[side].total, 0)).toBe(total);
    }
    expect(sides.sigmahq.total).toBeGreaterThan(sides.labs.total);
    expect(fixKinds.reduce((t, k) => t + k.proven + k.unproven, 0)).toBeLessThanOrEqual(fixedRules);
    expect(tacticRows("any").length).toBeGreaterThan(10);
  });
});

describe("ruleSets", () => {
  it("splits cloud, SaaS, apps and network into products with the same total", () => {
    const split = ruleSets().platforms.filter((p) => p.products.length);
    expect(split.map((p) => p.name)).toEqual(["Cloud and SaaS", "Apps and network"]);
    for (const p of split) {
      for (const side of ["sigmahq", "labs"] as const) expect(p.products.reduce((t, q) => t + q[side].total, 0)).toBe(p[side].total);
    }
  });
});

describe("layoutSankey", () => {
  const size = { width: 860, height: 380, labels: 170 };

  it("passes the same count into and out of a block, with no blocks on top of each other", () => {
    for (const { nodes, links } of [testFunnel("all", "any"), testFunnel("labs", "high"), ruleSets()]) {
      const { boxes, ribbons, height } = layoutSankey(nodes, links, size);
      for (const box of boxes) {
        const into = ribbons.filter((r) => r.to.id === box.id).reduce((t, r) => t + r.value, 0);
        const out = ribbons.filter((r) => r.from.id === box.id).reduce((t, r) => t + r.value, 0);
        if (into && out) expect([box.id, into]).toEqual([box.id, out]);
        expect(box.y + box.height).toBeLessThanOrEqual(height);
        for (const other of boxes) {
          if (other !== box && other.x === box.x && other.y > box.y) expect(other.y - box.y).toBeGreaterThanOrEqual(Math.max(36, box.height) - 0.001);
        }
      }
    }
  });

  it("leaves out blocks that nothing reaches", () => {
    const { boxes } = layoutSankey(testFunnel("atomic", "any").nodes, testFunnel("atomic", "any").links, size);
    expect(boxes.map((b) => b.id)).not.toContain("labs-tests");
  });
});
