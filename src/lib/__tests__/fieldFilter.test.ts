import { describe, expect, it } from "vitest";
import * as yaml from "js-yaml";
import { DROP_STEP_ID, dropFieldPipeline, exclusionFilter } from "@/lib/fieldFilter";
import { RSIGMA_TRANSFORMATION_KEYS, validatePipeline } from "@/lib/sigma/validatePipeline";

const rule = { id: "5f8f8863-d073-4873-998a-a5680941b515", title: "Example", logsource: { category: "process_creation" } };

type Step = { id: string; type: string; rule_conditions: unknown[]; field_name_conditions: { fields: string[] }[] };
const steps = (content: string) => (yaml.load(content) as { transformations: Step[] }).transformations;

describe("dropFieldPipeline", () => {
  it("drops the fields from the one rule, early", () => {
    const content = dropFieldPipeline(rule, ["CommandLine", "process.command_line", "CommandLine"]);
    const doc = yaml.load(content) as { name: string; priority: number };
    expect(doc.name).toBe("Fields removed from Example");
    expect(doc.priority).toBe(1);
    const [step] = steps(content);
    expect(step.id).toBe(DROP_STEP_ID);
    expect(step.type).toBe("drop_detection_item");
    expect(step.rule_conditions).toEqual([{ type: "rule_attribute", attribute: "id", value: rule.id }]);
    expect(step.field_name_conditions).toEqual([{ type: "include_fields", fields: ["CommandLine", "process.command_line"] }]);
  });

  it("adds later removals to the same step", () => {
    const first = dropFieldPipeline(rule, ["CommandLine"]);
    const second = dropFieldPipeline(rule, ["EventID", "CommandLine"], first);
    expect(steps(second)).toHaveLength(1);
    expect(steps(second)[0].field_name_conditions[0].fields).toEqual(["CommandLine", "EventID"]);
  });

  it("starts over when the existing file was edited beyond recognition", () => {
    const content = dropFieldPipeline(rule, ["Image"], "name: something else\ntransformations: []\n");
    expect(steps(content)[0].field_name_conditions[0].fields).toEqual(["Image"]);
  });

  it("is a valid pipeline that rsigma can run too", () => {
    const content = dropFieldPipeline(rule, ["CommandLine"]);
    expect("drop_detection_item" in RSIGMA_TRANSFORMATION_KEYS).toBe(true);
    expect(validatePipeline(content)).toEqual([]);
  });
});

describe("exclusionFilter", () => {
  it("types integer values as numbers and skips duplicates", () => {
    const first = exclusionFilter(rule, { field: "EventID", modifier: "equals", value: "4689" });
    const again = exclusionFilter(rule, { field: "EventID", modifier: "equals", value: "4689" }, first);
    const doc = yaml.load(again) as { filter: { selection: unknown[]; rules: string[] } };
    expect(doc.filter.selection).toEqual([{ EventID: 4689 }]);
    expect(doc.filter.rules).toEqual([rule.id]);
  });
});
