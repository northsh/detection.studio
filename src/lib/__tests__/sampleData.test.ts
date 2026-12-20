import { describe, expect, it } from "bun:test";
import { fieldStats, parseSample, pickColumns } from "../sampleData";

describe("parseSample", () => {
  it("reads a JSON array, NDJSON and one pretty-printed object", () => {
    expect(parseSample('[{"a":1},{"a":2}]')?.events).toEqual([{ a: 1 }, { a: 2 }]);
    expect(parseSample('{"a":1}\n\n{"a":2}\n')?.events).toEqual([{ a: 1 }, { a: 2 }]);
    expect(parseSample('{\n  "a": 1\n}')?.events).toEqual([{ a: 1 }]);
  });

  it("reads CSV with quoted cells", () => {
    expect(parseSample('Image,CommandLine\ncmd.exe,"echo ""a"", b"\n')?.events).toEqual([{ Image: "cmd.exe", CommandLine: 'echo "a", b' }]);
  });

  it("stops at the limit and says so", () => {
    const parsed = parseSample('{"a":1}\n{"a":2}\n{"a":3}', 2);
    expect(parsed?.events.length).toBe(2);
    expect(parsed?.truncated).toBe(true);
  });

  it("gives null for text it cannot index like the evaluator", () => {
    expect(parseSample('{"a":1}\nnot json')).toBeNull();
    expect(parseSample("plain text")).toBeNull();
  });
});

describe("columns", () => {
  const events = [
    { UtcTime: "t1", EventID: 1, Image: "a.exe", CommandLine: "a", Host: "h" },
    { UtcTime: "t2", EventID: 1, Image: "b.exe", CommandLine: "b", Host: "h", Extra: "" },
  ];
  const stats = fieldStats(events);

  it("counts fields with a value", () => {
    expect(stats.find((s) => s.field === "Image")).toEqual({ field: "Image", count: 2, distinct: 2, example: "a.exe" });
    expect(stats.find((s) => s.field === "Extra")).toBeUndefined();
  });

  it("puts the time first, then the rule's fields, and constant fields last", () => {
    expect(pickColumns(stats, ["CommandLine", "Missing"])).toEqual(["UtcTime", "CommandLine", "Image", "EventID", "Host"]);
  });
});
