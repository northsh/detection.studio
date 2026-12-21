import { describe, expect, it } from "bun:test";
import { STREAM_LIMIT, linesPerStreamHour, streams } from "../lokiLabels";

describe("Loki label cardinality", () => {
  it("multiplies the values of each label", () => {
    expect(streams(["service_name", "host", "env"])).toBe(12 * 40 * 3);
    expect(streams(["service_name", "host", "env"])).toBeLessThan(STREAM_LIMIT);
  });
  it("goes past the default stream limit with one dynamic label", () => {
    expect(streams(["service_name", "host", "user"])).toBeGreaterThan(STREAM_LIMIT);
  });
  it("never makes more streams than lines", () => {
    expect(streams(["host", "pid", "src_ip", "user"])).toBe(48_000_000);
    expect(linesPerStreamHour(["host", "pid", "src_ip", "user"])).toBeCloseTo(1 / 24);
  });
  it("is one stream with no labels", () => {
    expect(streams([])).toBe(1);
  });
});
