import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "bun:test";
import { initSync, evaluate } from "@/lib/rsigma-wasm/pkg/rsigma_wasm";
import { validatePipeline, RSIGMA_TRANSFORMATION_KEYS, RSIGMA_CONDITION_TYPES } from "@/lib/sigma/validatePipeline";
import { PIPELINE_SCHEMA } from "@/lib/sigma/pipelineSchema";
import type { PipelineParam } from "@/lib/sigma/pipelineSchemaTypes";
import { PIPELINE_EXAMPLES, renderPipelineExample } from "@/templates/pipelines/catalog";
import { supportedSiems } from "@/types/SIEMs";

const RULE = `title: Test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\cmd.exe'
  condition: selection
`;

const errors = (text: string) => validatePipeline(text).filter((d) => d.severity === "error");
const warnings = (text: string) => validatePipeline(text).filter((d) => d.severity === "warning");

describe("validatePipeline", () => {
  it("accepts every pipeline example for every SIEM", () => {
    for (const siem of supportedSiems) {
      for (const example of PIPELINE_EXAMPLES) {
        const text = renderPipelineExample(example, RULE, siem.id);
        expect(validatePipeline(text), `${example.id} on ${siem.id}`).toEqual([]);
      }
    }
  });

  it("reports YAML syntax errors with their line", () => {
    const [d] = validatePipeline("name: x\ntransformations:\n  - type: [oops\n");
    expect(d.severity).toBe("error");
    expect(d.message).toMatch(/^YAML/);
  });

  it("flags unknown top-level keys with a suggestion", () => {
    const [d] = errors("name: x\ntransformation:\n  - type: field_name_suffix\n    suffix: _x\n");
    expect(d).toMatchObject({ line: 2 });
    expect(d.message).toMatch(/Unknown pipeline key 'transformation'.*Did you mean 'transformations'/);
  });

  it("flags misspelt transformation types on their line", () => {
    const text =
      "name: x\ntransformations:\n  - id: a\n    type: field_name_suffix\n    suffix: _x\n  - id: b\n    type: feild_name_mapping\n    mapping: {a: b}\n";
    const [d] = errors(text);
    expect(d.line).toBe(7);
    expect(d.message).toMatch(/Unknown transformation type 'feild_name_mapping'.*Did you mean 'field_name_mapping'/);
  });

  it("flags unknown and missing parameters", () => {
    const text = "transformations:\n  - type: replace_string\n    regex: a\n    replacment: b\n";
    const messages = errors(text).map((d) => d.message);
    expect(messages).toContainEqual(expect.stringMatching(/'replacment' is not a parameter of 'replace_string'. Did you mean 'replacement'/));
    expect(messages).toContainEqual(expect.stringMatching(/'replace_string' needs 'replacement'/));
  });

  it("checks values of Literal parameters", () => {
    const [d] = errors("transformations:\n  - type: case\n    method: title\n");
    expect(d.message).toMatch(/'method' of 'case' must be one of: lower, upper, snake_case/);
  });

  it("checks condition types and their parameters", () => {
    const text =
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - type: logsorce\n        product: windows\n    field_name_conditions:\n      - type: include_fields\n        field: [a]\n";
    const messages = errors(text).map((d) => d.message);
    expect(messages).toContainEqual(expect.stringMatching(/Unknown condition type 'logsorce'.*Did you mean 'logsource'/));
    expect(messages).toContainEqual(expect.stringMatching(/'field' is not a parameter of condition 'include_fields'/));
  });

  it("warns about what the sample-data evaluator cannot run", () => {
    const w = warnings(
      "transformations:\n  - type: strict_field_mapping_failure\n  - type: field_name_mapping\n    mapping: {a: b}\n    rule_conditions:\n      - type: is_sigma_rule\n",
    );
    expect(w).toHaveLength(1);
    expect(w[0].message).toMatch(/does not support 'strict_field_mapping_failure'/);
  });

  it("checks finalizers and postprocessing", () => {
    const messages = errors(
      "transformations: []\npostprocessing:\n  - type: replace\n    pattern: a\n    replacement: b\nfinalizers:\n  - type: concatenate\n",
    ).map((d) => d.message);
    expect(messages).toEqual([expect.stringMatching(/Unknown finalizer type 'concatenate'.*Did you mean 'concat'/)]);
  });
});

/** A plausible value for a parameter, enough for the parsers to accept it. */
function sampleValue(p: PipelineParam): unknown {
  if (p.values?.length) return p.values[0];
  if (/dict|Mapping/.test(p.type)) return { a: "b" };
  if (/list|Sequence/.test(p.type)) return ["a"];
  if (/bool/.test(p.type)) return true;
  if (/int|float/.test(p.type) && !/str/.test(p.type)) return 1;
  return "a";
}

describe("rsigma support tables match the real rsigma build", () => {
  beforeAll(() => {
    const wasmUrl = new URL("../rsigma-wasm/pkg/rsigma_wasm_bg.wasm", import.meta.url);
    initSync({ module: readFileSync(fileURLToPath(wasmUrl)) });
  });

  const run = (pipeline: string) => JSON.parse(evaluate(RULE, "[{}]", JSON.stringify([pipeline]), "[]")) as { error?: string };

  it.each(Object.keys(PIPELINE_SCHEMA.transformations))("%s", (type) => {
    const block = PIPELINE_SCHEMA.transformations[type];
    const item: Record<string, unknown> = { type };
    for (const p of block.params) if (p.required) item[p.name] = sampleValue(p);
    const result = run(JSON.stringify({ transformations: [item] }));
    // rsigma checks keys before the type, so an unknown type with parameters
    // is reported as an unknown key
    const rejected = /unknown transformation type|unknown key/.test(result.error ?? "");
    expect(rejected, result.error).toBe(!(type in RSIGMA_TRANSFORMATION_KEYS));

    // Every key we claim rsigma accepts must not be rejected as unknown
    for (const key of RSIGMA_TRANSFORMATION_KEYS[type] ?? []) {
      const withKey = run(JSON.stringify({ transformations: [{ ...item, [key]: item[key] ?? "a" }] }));
      expect(withKey.error ?? "", `${type}.${key}`).not.toMatch(/unknown key/);
    }
  });

  it.each(Object.entries(RSIGMA_CONDITION_TYPES).flatMap(([group, types]) => types.map((t) => [group, t])))("%s: %s", (group, type) => {
    const result = run(JSON.stringify({ transformations: [{ type: "field_name_suffix", suffix: "_x", [group]: [{ type }] }] }));
    expect(result.error ?? "").not.toMatch(/unknown .*condition type/);
  });
});

/** One transformation item, indented under `transformations:`. */
const step = (body: string) => "transformations:\n  - type: field_name_suffix\n    suffix: _x\n" + body.replace(/^/gm, "    ") + "\n";
const postStep = (body: string) => "postprocessing:\n  - type: embed\n    prefix: a\n    suffix: b\n" + body.replace(/^/gm, "    ") + "\n";

describe("condition expressions (*_cond_expr), as pySigma checks them", () => {
  const ruleConds = "rule_conditions:\n  win:\n    type: logsource\n    product: windows\n  lin:\n    type: logsource\n    product: linux";
  const fieldConds = "field_name_conditions:\n  a:\n    type: include_fields\n    fields: [x]\n  b:\n    type: include_fields\n    fields: [y]";
  const detConds = "detection_item_conditions:\n  n:\n    type: is_null\n    cond: any\n  m:\n    type: match_string\n    cond: any\n    pattern: x";

  it.each([
    ["rule ids joined with or", `${ruleConds}\nrule_cond_expr: win or lin`],
    ["rule ids with not and parentheses", `${ruleConds}\nrule_cond_expr: (win and not lin)`],
    ["nested parentheses", `${ruleConds}\nrule_cond_expr: not (not (win or lin))`],
    ["field name ids", `${fieldConds}\nfield_name_cond_expr: a or b`],
    ["detection item ids", `${detConds}\ndetection_item_cond_expr: n and not m`],
    ["ids with dashes", "rule_conditions:\n  is-win:\n    type: logsource\n    product: windows\nrule_cond_expr: not is-win"],
    ["an expression with an unknown cond_op value pySigma ignores", `${ruleConds}\nrule_cond_expr: win or lin\nrule_cond_op: xor`],
    ["mapping conditions without an expression", ruleConds],
  ])("accepts %s", (_label, body) => {
    expect(errors(step(body))).toEqual([]);
  });

  it.each([
    ["conditions given as a list", "rule_conditions:\n  - type: logsource\n    product: windows\nrule_cond_expr: c1", /needs 'rule_conditions' as a mapping/],
    ["no conditions at all", "rule_cond_expr: win", /needs 'rule_conditions' as a mapping/],
    ["an unknown id", `${ruleConds}\nrule_cond_expr: win or mac or lin`, /refers to 'mac'/],
    ["an unused id", `${ruleConds}\nrule_cond_expr: win`, /does not use 'lin'/],
    ["cond_op together with an expression", `${ruleConds}\nrule_cond_expr: win or lin\nrule_cond_op: or`, /cannot be used together/],
    ["upper-case operators, which pySigma reads as ids", `${ruleConds}\nrule_cond_expr: win OR lin`, /refers to 'OR'/],
    ["a non-string expression", `${ruleConds}\nrule_cond_expr: [win, lin]`, /must be a string/],
    ["characters outside the grammar", `${ruleConds}\nrule_cond_expr: win | lin`, /may only use/],
    ["an unknown field name id", `${fieldConds}\nfield_name_cond_expr: a or c`, /refers to 'c'/],
    [
      "detection item conditions as a list",
      "detection_item_conditions:\n  - type: is_null\n    cond: any\ndetection_item_cond_expr: n",
      /needs 'detection_item_conditions'/,
    ],
  ])("rejects %s", (_label, body, message) => {
    const messages = errors(step(body)).map((d) => d.message);
    expect(messages).toContainEqual(expect.stringMatching(message));
  });

  it("reports the expression on its own line", () => {
    const text = step(`${ruleConds}\nrule_cond_expr: win`);
    const [d] = errors(text);
    expect(text.split("\n")[d.line - 1]).toMatch(/rule_cond_expr/);
  });

  it.each([
    ["accepts", `${"rule_conditions:\n  win:\n    type: logsource\n    product: windows"}\nrule_cond_expr: not win`, 0],
    ["rejects", "rule_conditions:\n  - type: logsource\n    product: windows\nrule_cond_expr: win", 1],
  ])("checks postprocessing rule expressions too (%s)", (_label, body, count) => {
    expect(errors(postStep(body))).toHaveLength(count);
  });
});

describe("parameter values", () => {
  it.each([
    ["negated: yes", "add_condition", "conditions: {a: b}\nnegated: yes"],
    ["negated: off", "add_condition", "conditions: {a: b}\nnegated: off"],
    ["negated: True", "add_condition", "conditions: {a: b}\nnegated: True"],
    ["force_type: ~", "set_value", "value: 1\nforce_type: ~"],
    ["force_type: null", "set_value", "value: 1\nforce_type: null"],
    ["force_type: num", "set_value", "value: 1\nforce_type: num"],
  ])("accepts %s", (_label, type, body) => {
    expect(errors(`transformations:\n  - type: ${type}\n${body.replace(/^/gm, "    ")}\n`)).toEqual([]);
  });

  it.each([
    ["negated: maybe", "add_condition", "conditions: {a: b}\nnegated: maybe"],
    ["force_type: int", "set_value", "value: 1\nforce_type: int"],
    ["method: null", "case", "method: null"],
    ["target_type: NUM", "convert_type", "target_type: NUM"],
  ])("rejects %s", (_label, type, body) => {
    expect(errors(`transformations:\n  - type: ${type}\n${body.replace(/^/gm, "    ")}\n`)).toHaveLength(1);
  });
});

describe("pipeline sections", () => {
  it.each([
    ["transformations: []", 0],
    ["transformations:", 1],
    ["transformations:\n#  - type: field_name_suffix\n#    suffix: _x", 1],
    ["postprocessing: ~", 1],
    ["finalizers:", 1],
    ["transformations: {type: field_name_suffix}", 1],
    ["transformations: field_name_suffix", 1],
    ["name: x", 0],
    ["# only a comment", 0],
    ["", 0],
  ])("%j has %i errors", (text, count) => {
    const found = errors(`${text}\n`);
    expect(found).toHaveLength(count);
    if (count) expect(found[0].message).toMatch(/must be a list/);
  });

  it.each([
    ["flow style", "transformations: [{type: field_name_suffix, suffix: _x}, {type: field_name_prefix, prefix: p_}]"],
    ["an anchored mapping merged into items", "transformations:\n  - &base\n    type: field_name_suffix\n    suffix: _x\n  - <<: *base\n    suffix: _y"],
    ["quoted keys and values", '"transformations":\n  - "type": \'field_name_suffix\'\n    "suffix": "_x"'],
    ["items at column 0", "transformations:\n- type: field_name_suffix\n  suffix: _x"],
    [
      "comments between items",
      "transformations:\n  # first\n  - type: field_name_suffix\n    suffix: _x # trailing\n  # second\n  - type: field_name_prefix\n    prefix: p_",
    ],
    ["a document start marker", "---\ntransformations:\n  - type: field_name_suffix\n    suffix: _x"],
    ["named conditions", "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      win: {type: logsource, product: windows}"],
    [
      "a mapping-form condition linked with or",
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_cond_op: or\n    rule_cond_not: true\n    rule_conditions:\n      - {type: logsource, product: windows}\n      - {type: tag, tag: attack.t1059}",
    ],
    ["vars and allowed_backends", "vars:\n  hosts: [a, b]\nallowed_backends: [splunk]\npriority: 20\ntransformations:\n  - type: value_placeholders"],
  ])("accepts %s", (_label, text) => {
    expect(errors(`${text}\n`)).toEqual([]);
  });

  it.each([
    ["a second YAML document", "transformations: []\n---\ntransformations: []", /^YAML/],
    ["a priority that is a string", "priority: high\ntransformations: []", /'priority' must be a number/],
    ["an item that is a string", "transformations:\n  - field_name_suffix", /Transformation 1 must be a mapping/],
    ["an item without type", "transformations:\n  - suffix: _x", /Transformation 1 has no 'type'/],
    ["a finalizer without type", "finalizers:\n  - separator: ','", /Finalizer 1 has no 'type'/],
    [
      "a postprocessing step of a transformation type",
      "postprocessing:\n  - type: field_name_suffix\n    suffix: _x",
      /Unknown transformation type 'field_name_suffix'/,
    ],
    [
      "a condition without type",
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - product: windows",
      /needs a 'type'/,
    ],
    [
      "a field name condition in rule_conditions",
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - type: include_fields\n        fields: [a]",
      /Unknown condition type 'include_fields' in 'rule_conditions'/,
    ],
    [
      "a rule condition in field_name_conditions",
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    field_name_conditions:\n      - type: logsource\n        product: windows",
      /Unknown condition type 'logsource' in 'field_name_conditions'/,
    ],
    ["conditions as a string", "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions: windows", /must be a list or a mapping/],
    [
      "a misspelt logsource key",
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - type: logsource\n        products: windows",
      /'products' is not a parameter of condition 'logsource'.*Did you mean 'product'/,
    ],
    ["an unknown top-level key", "transformation_items: []", /Unknown pipeline key/],
  ])("rejects %s", (_label, text, message) => {
    expect(errors(`${text}\n`).map((d) => d.message)).toContainEqual(expect.stringMatching(message));
  });
});

describe("transformations a backend adds", () => {
  const loki = (param: string) => `transformations:\n  - type: set_custom_log_source\n    ${param}:\n      service_name: tetragon\n`;

  it("takes the Loki backend's, which the evaluator does not run", () => {
    expect(validatePipeline(loki("selection")).map((d) => d.severity)).toEqual(["warning"]);
  });

  it("still checks its parameters", () => {
    expect(validatePipeline(loki("selector")).filter((d) => d.severity === "error")).toHaveLength(2);
  });
});
