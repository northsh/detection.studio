/** The checker must catch broken scenes: each test breaks a correct one on purpose. */
import { describe, expect, it } from "bun:test";
import { checkScene } from "../check";
import { layoutFlow } from "../layout";
import type { FlowStep, Scene } from "../types";

const STEPS: FlowStep[] = [
  { label: "Sysmon event 1", kind: "event", sub: "field User", group: "Windows host" },
  { label: "Elastic Agent", kind: "service", sub: "reads the event log", group: "Windows host", etl: ["extract"] },
  { label: "Logstash", kind: "service", sub: "queues during an outage", via: "Beats", etl: ["buffer"] },
  {
    label: "Route",
    branches: [
      { label: "Page", kind: "action", sub: "60 and above" },
      { label: "Ticket", kind: "event", sub: "30 to 59" },
    ],
  },
];

const scenes = () => layoutFlow(STEPS);
const row = () => scenes().find((s) => s.layout === "row")!;
const rail = () => scenes().find((s) => s.layout === "rail")!;
const broken = (s: Scene) => checkScene(s).join("\n");

describe("checkScene", () => {
  it("passes the untouched scenes", () => {
    for (const s of scenes()) expect(checkScene(s)).toEqual([]);
  });

  it("catches a tile moved onto another", () => {
    for (const s of [row(), rail()]) {
      s.tiles[1].cx = { ...s.tiles[0].cx };
      s.tiles[1].top = s.tiles[0].top + 10;
      expect(broken(s)).toContain("overlaps");
    }
  });

  it("catches a line wider than its space", () => {
    const s = row();
    const label = s.texts.find((t) => t.role === "label")!;
    label.lines[0].w += 400;
    expect(broken(s)).toContain("wider than its space");
  });

  it("catches lost words", () => {
    const s = rail();
    s.texts.find((t) => t.role === "sub")!.lines.pop();
    expect(broken(s)).toContain("lost text");
  });

  it("catches a missing arrowhead", () => {
    const s = row();
    s.heads = s.heads.filter((h) => h.to !== "s2");
    expect(broken(s)).toContain("no arrowhead reaches s2");
  });

  it("catches a gap in the strokes", () => {
    for (const s of [row(), rail()]) {
      // Drop the strokes that start at the first band, cutting it off from what follows
      const target = s.heads.find((h) => h.to === "s2")!;
      s.segments = s.segments.filter((g) => !(g.y2 === target.y && g.x2.o === target.x.o && g.x2.p === target.x.p));
      expect(broken(s)).toMatch(/ends no stroke|no stroke joins/);
    }
  });

  it("catches a stroke through a label", () => {
    const s = rail();
    const label = s.texts.find((t) => t.role === "label")!.lines[0];
    s.segments.push({ x1: label.x, y1: label.y + 5, x2: { p: label.x.p, o: label.x.o + label.w }, y2: label.y + 5 });
    expect(broken(s)).toContain("a stroke crosses label");
  });

  it("catches a step outside its band", () => {
    const s = row();
    s.bands[0].bottom = s.tiles[0].top + 10;
    expect(broken(s)).toContain("sticks out of band");
  });

  it("catches a step with no kind", () => {
    const s = row();
    s.tiles[2].kind = undefined;
    expect(broken(s)).toContain('step "Logstash" has no kind');
  });

  it("catches a drawing taller than its canvas", () => {
    const s = rail();
    s.height = 30;
    expect(broken(s)).toContain("leaves the canvas");
  });
});
