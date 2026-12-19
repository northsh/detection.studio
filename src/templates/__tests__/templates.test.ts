import { describe, it, expect, vi } from "bun:test";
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

    expect(pipeline.name).toBe("Splunk index & sourcetype");
    expect(pipeline.allowed_backends).toEqual(["splunk"]);
    expect(pipeline.postprocessing[0].rule_conditions[0]).toEqual({
      type: "logsource",
      product: "windows",
      category: "process_creation",
    });
    expect(out).not.toContain("must not leak");
  });

  it.each([
    ["esql", "transformations", "set_state"],
    ["loki", "transformations", "set_custom_attribute"],
    ["sqlite", "transformations", "set_state"],
    ["kusto", "transformations", "field_name_mapping"],
  ])("defaults to the first %s example", (kind, section, type) => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(RULE), kind)) as any;
    expect(pipeline[section][0].type).toBe(type);
    expect(pipeline.allowed_backends).toContain(kind);
  });

  it("falls back to generic field renaming for a SIEM without examples", () => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(RULE), "datadog")) as any;
    expect(pipeline.allowed_backends).toBeUndefined();
    expect(pipeline.transformations[0]).toMatchObject({
      type: "field_name_mapping",
      mapping: { Image: "image" },
    });
  });

  it("builds the requested example", () => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(RULE), "splunk", "splunk-stats")) as any;
    expect(pipeline.postprocessing[0].template).toMatch(/^\{query\}\n\| stats count/);
  });

  it("falls back to the workspace's selected SIEM when no kind is given", () => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(RULE))) as any;
    expect(pipeline.allowed_backends).toEqual(["loki"]);
  });

  // Regression: DETECTION-STUDIO-4Y. An unparsable rule crashed the menu.
  it("does not throw when the open rule is not valid YAML", () => {
    const pipeline = yaml.load(sigmaPipelineTemplate(file(DUPLICATE_KEY_RULE), "splunk")) as any;
    expect(pipeline.name).toBe("Splunk index & sourcetype");
  });

  it("still produces a pipeline when there is no open rule", () => {
    const pipeline = yaml.load(sigmaPipelineTemplate(undefined, "splunk", "rename-fields")) as any;
    expect(pipeline.transformations[0].mapping).toEqual({ Image: "image", CommandLine: "command_line" });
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

describe("sigmaFilterTemplate rule references", () => {
  const ruleWith = (meta: string) =>
    `title: R\n${meta}logsource:\n  product: windows\ndetection:\n  sel:\n    A: 1\n  condition: sel\n`;

  it.each([
    ["the id", "id: 11111111-2222-4333-8444-555555555555\nname: my_rule\n", "11111111-2222-4333-8444-555555555555"],
    ["the name when there is no id", "name: my_rule\n", "my_rule"],
    ["the first document of a correlation file", "name: base_rule\n", "base_rule"],
  ])("references %s", (_label, meta, expected) => {
    const content = ruleWith(meta) + "---\ntitle: C\ncorrelation:\n  type: event_count\n  rules: base_rule\n  timespan: 5m\n  condition:\n    gte: 2\n";
    const filter = yaml.load(sigmaFilterTemplate(file(content))) as any;
    expect(filter.filter.rules).toEqual([expected]);
  });

  it("falls back to a fresh id for a rule with neither id nor name", () => {
    const filter = yaml.load(sigmaFilterTemplate(file(ruleWith("")))) as any;
    expect(filter.filter.rules[0]).toMatch(/^[0-9a-f-]{36}$/);
  });

  it.each([
    ["category only", "logsource:\n  category: proxy\n", { category: "proxy" }],
    ["product and service", "logsource:\n  product: windows\n  service: security\n", { product: "windows", service: "security" }],
  ])("copies a logsource with %s", (_label, ls, expected) => {
    const filter = yaml.load(sigmaFilterTemplate(file(`title: R\n${ls}detection:\n  s:\n    A: 1\n  condition: s\n`))) as any;
    expect(filter.logsource).toEqual(expected);
  });
});
