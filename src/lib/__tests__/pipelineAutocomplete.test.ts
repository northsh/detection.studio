// @vitest-environment jsdom

import { describe, expect, it } from "bun:test";
import { sigmaCompletion, currentPipelineItem } from "@/lib/sigma/autocomplete/index.ts";

/** Run every completion source at the `|` (or `¦`, when the text has pipes) in `doc` and collect the labels. */
function complete(doc: string, explicit = true): string[] {
  const pos = doc.indexOf(doc.includes("¦") ? "¦" : "|");
  const value = doc.slice(0, pos) + doc.slice(pos + 1);
  const before = value.slice(0, pos);
  const lineBefore = before.slice(before.lastIndexOf("\n") + 1);
  const base = { before, lineBefore, pos, explicit, language: "yaml" };
  const editor = { value } as never;
  const context = { ...base, ...sigmaCompletion.context(base, editor) };
  return sigmaCompletion.sources.flatMap((source) => {
    const result = source(context as never, editor);
    return result ? result.options.map((o) => o.label) : [];
  });
}

describe("pipeline autocomplete", () => {
  it("finds the item under the cursor", () => {
    expect(currentPipelineItem("transformations:\n  - id: a\n    type: case\n    ")).toEqual({ type: "case", keys: ["id", "type"] });
    expect(currentPipelineItem("transformations:\n  - ")).toEqual({ type: undefined, keys: [] });
  });

  it("offers every pySigma transformation type", () => {
    const labels = complete("name: x\ntransformations:\n  - type: |");
    expect(labels).toEqual(expect.arrayContaining(["field_name_mapping", "case", "map_string", "strict_field_mapping_failure"]));
  });

  it("offers the parameters of the item's type, not those it already has", () => {
    const labels = complete("transformations:\n  - type: replace_string\n    regex: a\n    |");
    expect(labels).toContain("replacement");
    expect(labels).toContain("skip_special");
    expect(labels).not.toContain("regex");
    expect(labels).not.toContain("mapping");
    expect(labels).toContain("rule_conditions");
  });

  it("offers condition types and parameters inside condition lists", () => {
    expect(complete("transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - type: |")).toEqual(
      expect.arrayContaining(["logsource", "tag", "is_sigma_rule"]),
    );
    const params = complete("transformations:\n  - type: field_name_suffix\n    rule_conditions:\n      - type: logsource\n        |");
    expect(params).toEqual(expect.arrayContaining(["category", "product", "service"]));
    expect(params).not.toContain("suffix");
  });

  it("offers the allowed values of Literal parameters", () => {
    expect(complete("transformations:\n  - type: case\n    method: |")).toEqual(["lower", "upper", "snake_case"]);
    expect(complete("transformations:\n  - type: field_name_suffix\n    rule_cond_op: |")).toEqual(["and", "or"]);
  });

  it("offers finalizer types", () => {
    expect(complete("transformations: []\nfinalizers:\n  - type: |")).toEqual(expect.arrayContaining(["concat", "json", "template"]));
  });
});

const RULE_HEAD = "title: T\nlogsource:\n  product: windows\n";

describe("rule autocomplete in context", () => {
  it.each([
    // A selection named `filter` is not a Sigma filter's `filter:` section
    ["inside a detection selection named filter", `${RULE_HEAD}detection:\n  filter:\n    |`, ["rules"]],
    ["a filter selection value", `${RULE_HEAD}detection:\n  filter:\n    User: x\n  condition: |`, ["any"]],
    // Back at column 0 on a blank line, the cursor has left the section
    ["a blank line after detection", `${RULE_HEAD}detection:\n  sel:\n    a: b\n  condition: sel\n|`, ["selection", "condition"]],
    ["a blank line after logsource", "title: T\nlogsource:\n  product: windows\n|", ["category", "product", "service"]],
    ["a blank line after a pipeline's transformations", "transformations:\n  - type: field_name_suffix\n    suffix: _x\n|", ["type", "suffix", "id"]],
  ])("does not offer section keys %s", (_label, doc, unwanted) => {
    const labels = complete(doc);
    for (const label of unwanted) expect(labels).not.toContain(label);
  });

  it.each([
    ["a blank line after detection", `${RULE_HEAD}detection:\n  sel:\n    a: b\n  condition: sel\n|`, ["level", "tags", "falsepositives"]],
    ["a blank line after logsource", "title: T\nlogsource:\n  product: windows\n|", ["detection", "level"]],
    ["a Sigma filter's own section", "title: F\nlogsource:\n  product: windows\nfilter:\n  |", ["rules", "selection", "condition"]],
    ["a detection selection named filter", `${RULE_HEAD}detection:\n  filter:\n    User: x\n  |`, ["condition"]],
    ["an indented blank line inside detection", `${RULE_HEAD}detection:\n  sel:\n    a: b\n  |`, ["condition"]],
  ])("offers the right keys on %s", (_label, doc, wanted) => {
    expect(complete(doc)).toEqual(expect.arrayContaining(wanted));
  });

  it.each([
    ["postprocessing only", "name: x\npostprocessing:\n  - type: embed\n    prefix: a\n    suffix: b\n"],
    ["finalizers only", "name: x\nfinalizers:\n  - type: concat\n"],
    ["transformations", "name: x\ntransformations: []\n"],
  ])("offers pipeline keys, not rule keys, at the top of a pipeline with %s", (_label, doc) => {
    const labels = complete(`${doc}|`);
    expect(labels).toEqual(expect.arrayContaining(["priority", "allowed_backends", "vars"]));
    expect(labels).not.toContain("logsource");
    expect(labels).not.toContain("detection");
  });
});

describe("modifier autocomplete", () => {
  const modifiers = complete(`${RULE_HEAD}detection:\n  sel:\n    CommandLine|¦`);
  it.each([
    "contains",
    "all",
    "startswith",
    "endswith",
    "re",
    "i",
    "m",
    "s",
    "cidr",
    "exists",
    "expand",
    "fieldref",
    "windash",
    "base64offset",
    "neq",
    "cased",
    "gt",
    "gte",
    "lt",
    "lte",
    "utf16le",
    "wide",
    "minute",
    "year",
  ])("offers |%s", (modifier) => {
    expect(modifiers).toContain(modifier);
  });

  it("offers modifiers after a chain of modifiers", () => {
    expect(complete(`${RULE_HEAD}detection:\n  sel:\n    CommandLine|re|¦`)).toContain("i");
  });
});

describe("correlation autocomplete", () => {
  const corr = "title: C\ncorrelation:\n";
  const types = complete(`${corr}  type: |`);

  it.each(["event_count", "value_count", "temporal", "temporal_ordered", "value_sum", "value_avg", "value_percentile", "value_median"])(
    "offers type %s",
    (type) => {
      expect(types).toContain(type);
    },
  );

  it("does not offer the misspelt ordered_temporal", () => {
    expect(types).not.toContain("ordered_temporal");
  });

  const conditionKeys = complete(`${corr}  type: value_percentile\n  condition:\n    |`);
  it.each(["gt", "gte", "lt", "lte", "eq", "neq", "field", "percentile"])("offers condition key %s", (key) => {
    expect(conditionKeys).toContain(key);
  });

  it.each(["s", "w", "M", "y"])("offers a timespan in unit %s", (unit) => {
    expect(complete(`${corr}  timespan: |`).some((v) => v.endsWith(unit) && /^\d+/.test(v))).toBe(true);
  });
});

describe("autocomplete scoped to the rule under the cursor", () => {
  const twoRules = (second: string) =>
    `${RULE_HEAD}detection:\n  sel_first:\n    a: b\n  condition: sel_first\n---\n${RULE_HEAD}detection:\n  sel_second:\n    c: d\n${second}`;

  it.each([
    ["the condition key", twoRules("  |"), "condition", true],
    ["its own selection in the condition", twoRules("  condition: s|"), "sel_second", true],
    ["another document's selection in the condition", twoRules("  condition: s|"), "sel_first", false],
    ["the condition key once this rule has one", `${RULE_HEAD}detection:\n  sel:\n    a: b\n  condition: sel\n  |`, "condition", false],
    ["the any quantifier", `${RULE_HEAD}detection:\n  sel_a:\n    a: b\n  condition: a|`, "any", true],
    ["a wildcard pattern for selection prefixes", `${RULE_HEAD}detection:\n  sel_a:\n    a: b\n  sel_b:\n    a: c\n  condition: 1 of |`, "sel*", true],
  ])("%s", (_label, doc, label, offered) => {
    expect(complete(doc).includes(label)).toBe(offered);
  });

  it.each([
    ["level", `${RULE_HEAD}detection:\n  sel:\n    level: |`, "high"],
    ["status", `${RULE_HEAD}detection:\n  sel:\n    status: |`, "stable"],
    ["tags", `${RULE_HEAD}detection:\n  tags:\n    - |`, "attack.execution"],
  ])("does not offer rule %s values for a detection field of that name", (_label, doc, label) => {
    expect(complete(doc)).not.toContain(label);
  });

  it.each([
    ["level", "title: T\nlevel: |", "high"],
    ["status", "title: T\nstatus: |", "stable"],
    ["tags", "title: T\ntags:\n  - |", "attack.execution"],
  ])("offers rule %s values at the top level", (_label, doc, label) => {
    expect(complete(doc)).toContain(label);
  });
});

describe("pipeline autocomplete picks the registry of the cursor's section", () => {
  const T = "transformations:\n  - type: field_name_suffix\n    suffix: _x\n";
  it.each([
    ["a transformation type", `${T}  - type: |`, "field_name_mapping", "embed"],
    ["a postprocessing type", "postprocessing:\n  - type: |", "simple_template", "field_name_mapping"],
    ["a postprocessing type after transformations", `${T}postprocessing:\n  - type: |`, "embed", "field_name_mapping"],
    ["a finalizer type", `${T}finalizers:\n  - type: |`, "concat", "field_name_mapping"],
    ["a rule condition type", `${T}    rule_conditions:\n      - type: |`, "logsource", "include_fields"],
    ["a field name condition type", `${T}    field_name_conditions:\n      - type: |`, "include_fields", "logsource"],
    ["a detection item condition type", `${T}    detection_item_conditions:\n      - type: |`, "match_string", "logsource"],
    ["a named rule condition type", `${T}    rule_conditions:\n      win:\n        type: |`, "logsource", "include_fields"],
    ["a postprocessing rule condition type", "postprocessing:\n  - type: embed\n    rule_conditions:\n      - type: |", "logsource", "embed"],
    [
      "the next transformation after conditions",
      `${T}    rule_conditions:\n      - type: logsource\n        product: windows\n  - type: |`,
      "field_name_mapping",
      "logsource",
    ],
  ])("%s", (_label, doc, wanted, unwanted) => {
    const labels = complete(doc);
    expect(labels).toContain(wanted);
    expect(labels).not.toContain(unwanted);
  });

  it.each([
    [
      "a postprocessing item",
      "postprocessing:\n  - type: embed\n    |",
      ["prefix", "suffix", "rule_conditions", "rule_cond_expr"],
      ["field_name_conditions", "detection_item_conditions", "mapping"],
    ],
    ["a finalizer", "transformations: []\nfinalizers:\n  - type: concat\n    |", ["separator"], ["rule_conditions", "id"]],
    [
      "a rule condition",
      "transformations:\n  - type: field_name_suffix\n    rule_conditions:\n      - type: tag\n        |",
      ["tag"],
      ["rule_conditions", "suffix", "id"],
    ],
    ["a transformation", "transformations:\n  - type: field_name_mapping\n    |", ["mapping", "rule_cond_expr", "field_name_cond_not"], ["prefix"]],
  ])("keys of %s", (_label, doc, wanted, unwanted) => {
    const labels = complete(doc);
    expect(labels).toEqual(expect.arrayContaining(wanted));
    for (const u of unwanted) expect(labels).not.toContain(u);
  });

  it.each([
    [
      "processing_state op",
      "transformations:\n  - type: field_name_suffix\n    rule_conditions:\n      - type: processing_state\n        op: |",
      ["eq", "ne", "gte"],
    ],
    [
      "include_fields mode",
      "transformations:\n  - type: field_name_suffix\n    field_name_conditions:\n      - type: include_fields\n        mode: |",
      ["plain", "re"],
    ],
    ["add_condition negated", "transformations:\n  - type: add_condition\n    negated: |", ["true", "false"]],
    ["field_name_cond_not", "transformations:\n  - type: add_condition\n    field_name_cond_not: |", ["true", "false"]],
    ["postprocessing rule_cond_op", "postprocessing:\n  - type: embed\n    rule_cond_op: |", ["and", "or"]],
  ])("values of %s", (_label, doc, wanted) => {
    expect(complete(doc)).toEqual(expect.arrayContaining(wanted));
  });
});

describe("condition completions list the rule's search identifiers", () => {
  const det = (body: string, condition = "s|") => `${RULE_HEAD}detection:\n${body}  condition: ${condition}`;
  it.each([
    ["a selection", det("  selection:\n    a: b\n"), "selection", true],
    ["a keyword list", det("  keywords:\n    - foo\n"), "keywords", true],
    ["a list of maps", det("  sel_list:\n    - a: b\n    - c: d\n"), "sel_list", true],
    ["a nested field", det("  selection:\n    a: b\n"), "a", false],
    ["the timeframe setting", det("  selection:\n    a: b\n  timeframe: 5m\n"), "timeframe", false],
    ["a selection after the condition", `${RULE_HEAD}detection:\n  condition: s|\n  selection_late:\n    a: b\n`, "selection_late", true],
  ])("%s", (_label, doc, label, offered) => {
    expect(complete(doc).includes(label)).toBe(offered);
  });
});
