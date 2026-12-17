import { describe, it, expect, vi } from "vitest";
import * as yaml from "js-yaml";
import type { FileItem } from "@/types/types";

// The pipeline template only consults the workspace store when no target is
// given; stub it so the test doesn't pull in the whole app store graph.
vi.mock("@/stores/WorkspaceStore.ts", () => ({
  useWorkspaceStore: () => ({
    currentWorkspace: { sigmaStore: () => ({ selected_siem: "loki" }) },
  }),
}));

import sigmaPipelineTemplate from "@/templates/SigmaPipelineTemplate";
import sigmaFilterTemplate from "@/templates/SigmaFilterTemplate";
import { parseFirstYamlDocument } from "@/templates/template_utils";

const RULE = `title: Test
id: 5f3c1c2a-1111-4222-8333-944455556666
logsource:
  product: windows
  category: process_creation
  definition: some text that must not leak into the pipeline
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
`;

// From DETECTION-STUDIO-4Y: a rule with a duplicated key, typical mid-edit.
const DUPLICATE_KEY_RULE = `title: Broken
logsource:
  product: windows
detection:
  selection:
    class_uid: 1007
status: 'Failure'
status: 'Failure'
  condition: selection
`;

const file = (content: string): FileItem => ({
  id: "f1",
  name: "rule",
  content,
  type: "sigma",
});

describe("sigmaPipelineTemplate", () => {
  // Regression: DETECTION-STUDIO-4W / -50. js-yaml 5 cannot dump class
  // instances, so "New → Sigma Pipeline" threw for every open rule.
  it("produces a valid pipeline document for a rule", () => {
    const out = sigmaPipelineTemplate(file(RULE), "splunk");
    const pipeline = yaml.load(out) as any;

    expect(pipeline.name).toBe("Example Sigma Pipeline Config");
    expect(pipeline.priority).toBe(100);
    expect(pipeline.transformations.map((t: any) => t.type)).toEqual([
      "add_condition",
      "field_name_mapping",
    ]);
    expect(pipeline.transformations[0].rule_conditions[0]).toEqual({
      type: "logsource",
      product: "windows",
      category: "process_creation",
    });
  });

  it.each([
    ["esql", "set_state"],
    ["loki", "set_custom_log_source"],
  ])("adds the %s-specific transformation", (kind, type) => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(RULE), kind)) as any;
    expect(pipeline.transformations[0].type).toBe(type);
  });

  it("falls back to the workspace's selected SIEM when no kind is given", () => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(RULE))) as any;
    expect(pipeline.transformations[0].type).toBe("set_custom_log_source");
  });

  // Regression: DETECTION-STUDIO-4Y. An unparsable rule crashed the menu.
  it("does not throw when the open rule is not valid YAML", () => {
    const out = sigmaPipelineTemplate(file(DUPLICATE_KEY_RULE), "splunk");
    const pipeline = yaml.load(out) as any;
    expect(pipeline.transformations[0].rule_conditions[0]).toEqual({ type: "logsource" });
  });

  it("returns an empty string when there is no open rule", () => {
    expect(sigmaPipelineTemplate(undefined as unknown as FileItem, "splunk")).toBe("");
  });
});

describe("sigmaFilterTemplate", () => {
  it("copies the rule's logsource and id into a valid filter", () => {
    const filter = yaml.load(sigmaFilterTemplate(file(RULE))) as any;
    expect(filter.logsource).toMatchObject({ product: "windows", category: "process_creation" });
    expect(filter.filter.rules).toEqual(["5f3c1c2a-1111-4222-8333-944455556666"]);
  });

  it("still produces a valid filter when the rule is not valid YAML", () => {
    const filter = yaml.load(sigmaFilterTemplate(file(DUPLICATE_KEY_RULE))) as any;
    expect(filter.logsource).toEqual({});
    expect(filter.filter.rules).toHaveLength(1);
  });
});

describe("parseFirstYamlDocument", () => {
  it.each([
    ["invalid YAML", DUPLICATE_KEY_RULE],
    ["a scalar", "just a string"],
    ["a list", "- a\n- b"],
    ["an empty document", ""],
  ])("returns {} for %s", (_label, input) => {
    expect(parseFirstYamlDocument(input)).toEqual({});
  });

  it("returns only the first document of a multi-document file", () => {
    expect(parseFirstYamlDocument("a: 1\n---\nb: 2\n")).toEqual({ a: 1 });
  });
});
