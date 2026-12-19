import { describe, expect, it } from "bun:test";
import { linesAt, linesNamingFields, parseRanges, ruleFields } from "@/components/docs/focusLines";

describe("parseRanges", () => {
  it.each([
    ["", []],
    ["3", [3]],
    ["3,5-7", [3, 5, 6, 7]],
    [" 2 , 4-4 ", [2, 4]],
    ["7-5", []],
    ["x,2", [2]],
  ])("%j", (spec, expected) => expect(parseRanges(spec)).toEqual(expected));
});

describe("linesAt", () => {
  const text = "a: 1\n  b: 2\n\nc: 3";
  it("returns the trimmed text of each line with its repeat index", () =>
    expect(linesAt(text, [1, 2, 4])).toEqual(["a: 1\u00000", "b: 2\u00000", "c: 3\u00000"]));
  it("tells repeated lines apart", () => expect(linesAt("x: 1\ny: 2\nx: 1", [3])).toEqual(["x: 1\u00001"]));
  it("skips blank and missing lines", () => expect(linesAt(text, [3, 9])).toEqual([]));
});

describe("ruleFields", () => {
  it.each([
    ["plain and modified fields", "detection:\n  sel:\n    Image|endswith: x\n    CommandLine: y\n  condition: sel\n", ["Image", "CommandLine"]],
    [
      "list items and dotted names",
      "detection:\n  sel:\n    - userIdentity.type: Root\n    - eventName: X\n  condition: sel\n",
      ["userIdentity.type", "eventName"],
    ],
    ["stops at the next top-level key", "detection:\n  sel:\n    Image: x\n  condition: sel\nfalsepositives:\n  - Admin: scripts\n", ["Image"]],
    ["no detection", "title: x\n", []],
  ])("%s", (_name, rule, expected) => expect(ruleFields(rule)).toEqual(expected));
});

describe("linesNamingFields", () => {
  const pipeline = "mapping:\n  Image: process.executable\n  eventtype: eventType\n  'CommandLine': process.command_line\n  Imagery: other\n";
  it("finds mapping keys, quoted or not", () =>
    expect(linesNamingFields(pipeline, ["Image", "CommandLine"])).toEqual(["Image: process.executable", "'CommandLine': process.command_line"]));
  it("ignores case, since some pipelines map lower-cased names", () => expect(linesNamingFields(pipeline, ["eventType"])).toEqual(["eventtype: eventType"]));
  it("matches whole names only", () => expect(linesNamingFields(pipeline, ["Imag"])).toEqual([]));
  it("returns nothing for no fields", () => expect(linesNamingFields(pipeline, [])).toEqual([]));
});
