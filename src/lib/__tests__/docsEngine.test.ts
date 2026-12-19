import { describe, expect, it } from "bun:test";
import { parse } from "yaml";
import { conversionError, resolveRuleAttributes } from "@/lib/docsEngine";

const rule = (extra: string) => `title: Example
${extra}
logsource:
  product: windows
detection:
  selection:
    Image: x
  condition: selection
`;

const pipeline = (condition: string, more = "") => `name: Scoped
priority: 10
transformations:
  - id: scoped
    type: add_condition
    conditions:
      ComputerName: 'DC*'
${more}    rule_conditions:
${condition}
`;

const ids = (yaml: string) => (parse(yaml).transformations ?? []).map((t: { id: string }) => t.id);
const conditions = (yaml: string) => parse(yaml).transformations?.[0]?.rule_conditions;

describe("resolveRuleAttributes", () => {
  it.each([
    ["scope list, op in, present", "scope:\n  - domain_controller", "op: in\n        value: domain_controller", true],
    ["scope list, op in, absent", "scope:\n  - server", "op: in\n        value: domain_controller", false],
    ["scope list, op not_in, absent", "scope:\n  - server", "op: not_in\n        value: domain_controller", true],
    ["no scope at all", "", "op: in\n        value: domain_controller", false],
    ["custom string attribute, eq", "team: platform", "value: platform", true],
    ["custom string attribute, ne", "team: platform", "op: ne\n        value: platform", false],
    ["built-in level, eq", "level: high", "value: high", true],
  ])("%s", (_name, ruleExtra, condition, applies) => {
    const p = pipeline(`      - type: rule_attribute\n        attribute: ${ruleExtra.split(":")[0] || "scope"}\n        ${condition}`);
    const out = resolveRuleAttributes(p, rule(ruleExtra));
    expect(ids(out)).toEqual(applies ? ["scoped"] : []);
    if (applies) expect(conditions(out)).toBeUndefined();
  });

  it("keeps other conditions on an item whose attributes match", () => {
    const p = pipeline("      - type: rule_attribute\n        attribute: level\n        value: high\n      - type: logsource\n        product: windows");
    expect(conditions(resolveRuleAttributes(p, rule("level: high")))).toEqual([{ type: "logsource", product: "windows" }]);
  });

  it("inverts with rule_cond_not when it is the only kind of condition", () => {
    const p = pipeline("      - type: rule_attribute\n        attribute: level\n        value: high", "    rule_cond_not: true\n");
    expect(ids(resolveRuleAttributes(p, rule("level: high")))).toEqual([]);
    expect(ids(resolveRuleAttributes(p, rule("level: low")))).toEqual(["scoped"]);
  });

  it.each([
    ["or", "    rule_cond_op: or\n"],
    ["an expression", "    rule_cond_expr: cond1\n"],
  ])("leaves items combined with %s untouched", (_name, more) => {
    const p = pipeline("      - type: rule_attribute\n        attribute: level\n        value: high", more);
    expect(resolveRuleAttributes(p, rule("level: low"))).toBe(p);
  });

  it("returns pipelines without rule_attribute, or that do not parse, unchanged", () => {
    expect(resolveRuleAttributes("name: x\npriority: 1\n", rule(""))).toBe("name: x\npriority: 1\n");
    expect(resolveRuleAttributes("rule_attribute: [", rule(""))).toBe("rule_attribute: [");
  });

  it("applies to postprocessing items too", () => {
    const p = `name: P\npostprocessing:\n  - id: join\n    type: simple_template\n    template: "{query} | x"\n    rule_conditions:\n      - type: rule_attribute\n        attribute: scope\n        op: in\n        value: developer_workstation\n`;
    expect(parse(resolveRuleAttributes(p, rule("scope:\n  - server"))).postprocessing).toEqual([]);
    expect(parse(resolveRuleAttributes(p, rule("scope:\n  - developer_workstation"))).postprocessing).toHaveLength(1);
  });
});

describe("conversionError", () => {
  it("keeps a multi-line exception message and drops the traceback", () => {
    const tb = [
      "Traceback (most recent call last):",
      '  File "/lib/convert.py", line 12, in convert',
      "    raise e",
      "sigma.exceptions.SigmaTransformationError: Invalid SigmaDetectionItem field name encountered: Computer. Please use valid fields:",
      "AccountDomain, AccountName",
    ].join("\n");
    expect(conversionError(tb)).toBe(
      "sigma.exceptions.SigmaTransformationError: Invalid SigmaDetectionItem field name encountered: Computer. Please use valid fields: AccountDomain, AccountName",
    );
  });

  it("returns text without an exception line unchanged", () => {
    expect(conversionError("worker timed out")).toBe("worker timed out");
  });
});
