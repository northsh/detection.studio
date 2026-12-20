import { describe, expect, it } from "bun:test";
import * as fc from "fast-check";
import { breakParts, measure, sameText, wrapBalanced, wrapGreedy, type TextStyle } from "../measure";

const label: TextStyle = { face: "semibold", size: 13, lineHeight: 16.25 };

describe("measure", () => {
  it("grows with each character and with weight", () => {
    expect(measure("Sysmon", label)).toBeGreaterThan(measure("Sysmo", label));
    expect(measure("W", label)).toBeGreaterThan(measure("W", { ...label, face: "regular" }));
    expect(measure("", label)).toBe(0);
  });

  it("adds tracking per character", () => {
    const band: TextStyle = { face: "semibold", size: 11, lineHeight: 16, tracking: 0.05, uppercase: true };
    expect(measure("ab", band) - measure("ab", { ...band, tracking: 0 })).toBeCloseTo(2 * 0.05 * 11);
  });

  it("splits identifiers at their seams", () => {
    expect(breakParts("full_access_as_app")).toEqual(["full_", "access_", "as_", "app"]);
    expect(breakParts("process.executable")).toEqual(["process.", "executable"]);
    expect(breakParts("CreateAccessKey")).toEqual(["Create", "Access", "Key"]);
  });
});

const text = fc
  .array(
    fc.oneof(
      fc.stringMatching(/^[a-zA-Z]{1,14}$/),
      fc.constantFrom("process.executable", "svc_inventory", "C:\\Users\\Public\\svc.exe", "w3wp.exe", "-urlcache"),
    ),
    { minLength: 1, maxLength: 8 },
  )
  .map((w) => w.join(" "));

describe("line breaking", () => {
  it("keeps every character and stays inside the width", () => {
    fc.assert(
      fc.property(text, fc.integer({ min: 30, max: 400 }), (t, width) => {
        for (const wrap of [wrapGreedy, wrapBalanced]) {
          const lines = wrap(t, width, label);
          expect(sameText(lines, t)).toBe(true);
          for (const l of lines) expect(measure(l, label)).toBeLessThanOrEqual(width + 1e-6);
        }
      }),
      { numRuns: 400 },
    );
  });

  it("balances without adding lines", () => {
    fc.assert(
      fc.property(text, fc.integer({ min: 60, max: 400 }), (t, width) => {
        expect(wrapBalanced(t, width, label).length).toBe(wrapGreedy(t, width, label).length);
      }),
      { numRuns: 300 },
    );
  });
});
