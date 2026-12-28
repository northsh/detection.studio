import { describe, expect, it } from "bun:test";
import * as fc from "fast-check";
import { checkScene } from "../check";
import { layoutFlow, MAX_WIDTH, RAIL_WIDTHS } from "../layout";
import { KINDS } from "../shapes";
import type { EtlStage, FlowStep } from "../types";

const WORDS = [
  "Sysmon",
  "event",
  "1",
  "Windows",
  "host",
  "Elastic",
  "Agent",
  "process.executable",
  "svc_inventory",
  "CreateAccessKey",
  "w3wp.exe",
  "C:\\Users\\Public\\svc.exe",
  "field_name_mapping",
  "SIEM",
  "index",
  "the",
  "a",
  "scheduled",
  "search",
  "every",
  "5",
  "minutes",
  "Defender",
  "XDR",
  "queues",
  "during",
  "an",
  "outage",
];
const word = fc.oneof({ weight: 4, arbitrary: fc.constantFrom(...WORDS) }, { weight: 1, arbitrary: fc.stringMatching(/^[a-z]{1,20}$/) });
const text = (max: number) => fc.array(word, { minLength: 1, maxLength: max }).map((w) => w.join(" "));
const etl = fc.subarray<EtlStage>(["extract", "transform", "load", "buffer"]);
const kind = fc.constantFrom(...KINDS);
const icon = fc.constantFrom("splunk", "elastic", "aws");

const plain = fc.record({ label: text(4), kind, sub: text(9), accent: fc.boolean(), etl, icon }, { requiredKeys: ["label", "kind"] }) as fc.Arbitrary<FlowStep>;

const step: fc.Arbitrary<FlowStep> = fc.oneof(
  {
    weight: 5,
    arbitrary: fc.record(
      {
        label: text(4),
        kind,
        sub: text(9),
        via: text(5),
        accent: fc.boolean(),
        etl,
        icon,
        group: fc.constantFrom("Windows host", "Production SIEM", "Git repository"),
      },
      { requiredKeys: ["label", "kind"] },
    ) as fc.Arbitrary<FlowStep>,
  },
  {
    weight: 1,
    arbitrary: fc.record(
      { label: text(3), via: text(4), branches: fc.array(plain, { minLength: 1, maxLength: 5 }) },
      { requiredKeys: ["label", "branches"] },
    ) as fc.Arbitrary<FlowStep>,
  },
);
const flow = fc.array(step, { minLength: 1, maxLength: 7 });

describe("layoutFlow", () => {
  it("covers every width from the narrowest phone up, with no gap or overlap", () => {
    fc.assert(
      fc.property(flow, (steps) => {
        const ranges = layoutFlow(steps).map((s) => s.range);
        expect(ranges[0][0]).toBe(RAIL_WIDTHS[0]);
        expect(ranges[ranges.length - 1][1]).toBe(MAX_WIDTH);
        for (let i = 1; i < ranges.length; i++) expect(ranges[i][0]).toBe(ranges[i - 1][1]);
      }),
      { numRuns: 200 },
    );
  });

  it("draws every step once", () => {
    fc.assert(
      fc.property(flow, (steps) => {
        const expected = steps.flatMap((s, i) => (s.branches ? s.branches.map((_, b) => `s${i}.${b}`) : [`s${i}`])).sort();
        for (const scene of layoutFlow(steps)) expect(scene.tiles.map((t) => t.id).sort()).toEqual(expected);
      }),
      { numRuns: 200 },
    );
  });

  it("holds every invariant at every width", () => {
    fc.assert(
      fc.property(flow, (steps) => {
        for (const scene of layoutFlow(steps)) {
          const errs = checkScene(scene);
          if (errs.length) throw new Error(`${scene.layout} ${scene.range.join("-")}: ${errs.slice(0, 5).join("; ")}\n${JSON.stringify(steps)}`);
        }
      }),
      { numRuns: 300 },
    );
  });

  it("reads down the rail where a fan-out is too narrow for its ETL glyphs", () => {
    const steps: FlowStep[] = [
      { label: "Sysmon", kind: "file" },
      { label: "Sysmon", kind: "file", group: "Windows host" },
      {
        label: "a",
        branches: [
          { label: "Sysmon", kind: "file", etl: ["extract", "transform", "load", "buffer"] },
          { label: "Sysmon", kind: "file" },
        ],
      } as FlowStep,
    ];
    const scenes = layoutFlow(steps);
    expect(scenes.flatMap(checkScene)).toEqual([]);
    expect(scenes.find((s) => s.range[0] <= 460 && s.range[1] > 460)!.layout).toBe("rail");
  });

  it("reads in order", () => {
    fc.assert(
      fc.property(flow, (steps) => {
        for (const scene of layoutFlow(steps)) {
          const firsts = steps.map((s, i) => scene.tiles.find((t) => t.id === (s.branches ? `s${i}.0` : `s${i}`))!);
          for (let i = 1; i < firsts.length; i++) {
            if (scene.layout === "row")
              expect(firsts[i].cx.p * scene.range[0] + firsts[i].cx.o).toBeGreaterThan(firsts[i - 1].cx.p * scene.range[0] + firsts[i - 1].cx.o);
            else expect(firsts[i].top).toBeGreaterThan(firsts[i - 1].top);
          }
        }
      }),
      { numRuns: 200 },
    );
  });
});
