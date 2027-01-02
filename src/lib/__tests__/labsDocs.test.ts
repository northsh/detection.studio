import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expandLabsFigures, greedyOrder, labsFigures, logOrder } from "@/docs/labsFigures";
import { renderMermaid } from "@/docs/mermaid";
import { ENGINES, ENGINE_CASES, LOG_NAMES, SENSOR_TESTS, SYSMON, SYSMON_EVENTS, covered, logSteps, seenBy } from "@/lib/explorables/labs";

const PAGES = join(import.meta.dir, "../../docs/pages");
const pages = readdirSync(PAGES, { recursive: true, encoding: "utf8" })
  .filter((f) => f.endsWith(".md"))
  .map((file) => ({ file, source: readFileSync(join(PAGES, file), "utf8") }));

describe("Labs figures", () => {
  const sets = (...logs: string[][]) => logs.map((l) => new Set(l));

  it("orders logs by the tests each one adds", () => {
    expect(greedyOrder(sets(["a"], ["a", "b"], ["a", "b"], ["c"], ["b"], ["c", "b"]))).toEqual(["b", "a", "c"]);
  });

  it("puts the logs after the first few together without losing a test", () => {
    const tests = sets(["a"], ["a"], ["a"], ["b"], ["b"], ["c"], ["d"], ["c", "d"]);
    const { logs, sets: masks } = logOrder(tests, 2);
    expect(logs).toEqual(["a", "b", "other"]);
    expect(covered(masks, 0b111)).toBe(8);
    expect(covered(masks, 0b001)).toBe(3);
  });

  it("adds up to every matched test on each platform, with a name for each log", () => {
    const { order, counts } = labsFigures();
    for (const platform of ["windows", "linux", "macos"] as const) {
      const { logs, sets: masks } = order[platform];
      const steps = logSteps(logs, masks, (1 << logs.length) - 1);
      expect(steps.reduce((sum, s) => sum + s.adds, 0)).toBe(counts[`${platform}-matched`]);
      expect(logs.filter((l) => !LOG_NAMES[l])).toEqual([]);
    }
  });

  it("gives what a log would add while it is off", () => {
    const masks: [number, number][] = [
      [0b01, 3],
      [0b10, 2],
      [0b11, 4],
    ];
    expect(logSteps(["a", "b"], masks, 0b10)).toEqual([
      { log: "a", on: false, before: 0, adds: 7 },
      { log: "b", on: true, before: 0, adds: 6 },
    ]);
  });

  it("fills in numbers and tables, and refuses a name it doesn't know", () => {
    expect(expandLabsFigures("has {labs:tests} tests")).toMatch(/^has [\d,]+ tests$/);
    expect(expandLabsFigures('<LabsTable name="systems" />')).toContain("| Windows Server 2022 |");
    expect(() => expandLabsFigures("{labs:nothing}")).toThrow("nothing");
    expect(() => expandLabsFigures('<LabsTable name="nothing" />')).toThrow("nothing");
  });

  it("fills in every page", () => {
    for (const { source } of pages) expect(expandLabsFigures(source)).not.toMatch(/\{labs:|<LabsTable/);
  });
});

describe("Labs measurements", () => {
  it("names every Sysmon event, and its counts make the hour's total", () => {
    for (const setup of SYSMON) {
      const ids = Object.keys(setup.events).map(Number);
      expect(ids.filter((id) => !SYSMON_EVENTS[id])).toEqual([]);
      const sum = Object.values(setup.events).reduce((a, b) => a + b, 0);
      expect(Math.abs(sum - setup.volume)).toBeLessThanOrEqual(5);
    }
  });

  it("sees all seven attacks with the audit log and Tetragon", () => {
    expect(seenBy(SENSOR_TESTS, ["audit"])).toBe(5);
    expect(seenBy(SENSOR_TESTS, ["audit", "tetragon"])).toBe(7);
  });

  it("explains each check that went wrong on Elasticsearch once", () => {
    for (const engine of ENGINES) expect([engine.id, engine.causes.reduce((sum, c) => sum + c.cases, engine.passed)]).toEqual([engine.id, ENGINE_CASES]);
  });
});

describe("mermaid fences", () => {
  const fences = pages.flatMap(({ file, source }) =>
    [...source.matchAll(/^```mermaid \[(.+)\]\n([\s\S]*?)^```/gm)].map((m) => ({ file, title: m[1], code: m[2] })),
  );

  it("finds them", () => expect(fences.length).toBeGreaterThan(5));

  for (const { file, title, code } of fences) {
    it(`${file}: ${title}`, () => {
      const svg = renderMermaid(code, title);
      expect(svg).not.toMatch(/<style|@import|https?:\/\/(?!www\.w3\.org)/);
      // Wider than this and a phone has to scroll far
      expect(Number(/width="([\d.]+)"/.exec(svg)![1])).toBeLessThanOrEqual(720);
    });
  }

  it("needs a title", () => expect(() => renderMermaid("flowchart TD\n A --> B", "")).toThrow("title"));
});
