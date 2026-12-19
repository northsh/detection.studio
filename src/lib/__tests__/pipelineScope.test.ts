import { describe, expect, it } from "bun:test";
import { pipelineAppliesTo } from "@/lib/pipelineScope";

describe("pipelineAppliesTo", () => {
  it("applies pipelines without allowed_backends everywhere", () => {
    expect(pipelineAppliesTo("name: x\ntransformations: []", "splunk")).toBe(true);
    expect(pipelineAppliesTo("name: x\nallowed_backends: []", "splunk")).toBe(true);
  });

  it("restricts pipelines to the listed backends", () => {
    const yml = "name: x\nallowed_backends:\n  - splunk\n  - esql\n";
    expect(pipelineAppliesTo(yml, "splunk")).toBe(true);
    expect(pipelineAppliesTo(yml, "esql")).toBe(true);
    expect(pipelineAppliesTo(yml, "kusto")).toBe(false);
  });

  it("accepts a single backend written as a string", () => {
    expect(pipelineAppliesTo("allowed_backends: loki", "loki")).toBe(true);
    expect(pipelineAppliesTo("allowed_backends: loki", "splunk")).toBe(false);
  });

  it("matches the pySigma backend name as well as the SIEM id", () => {
    expect(pipelineAppliesTo("allowed_backends: [opensearch_lucene]", "opensearch")).toBe(true);
    expect(pipelineAppliesTo("allowed_backends: [tenzir_tql2]", "tenzir")).toBe(true);
    expect(pipelineAppliesTo("allowed_backends: [opensearch_lucene]", "lucene")).toBe(false);
  });

  it("lets unparsable or non-mapping pipelines through so the engines report them", () => {
    expect(pipelineAppliesTo("name: [unclosed", "splunk")).toBe(true);
    expect(pipelineAppliesTo("- a list", "splunk")).toBe(true);
    expect(pipelineAppliesTo("", "splunk")).toBe(true);
  });

  it("applies everything when no SIEM is selected", () => {
    expect(pipelineAppliesTo("allowed_backends: [splunk]", undefined)).toBe(true);
  });
});
