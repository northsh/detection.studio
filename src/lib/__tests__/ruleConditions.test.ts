import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { ruleLogsource, stepAppliesToField, stepAppliesToRule, type Maybe } from "@/lib/ruleConditions";

const winProc = {
  id: "11111111-1111-1111-1111-111111111111",
  title: "Proc",
  status: "test",
  tags: ["attack.execution", "attack.t1059"],
  logsource: { product: "windows", category: "process_creation" },
};
const linuxProc = { ...winProc, logsource: { product: "linux", category: "process_creation" } };
const winSecurity = { ...winProc, tags: [], logsource: { product: "windows", service: "security" } };
const noLogsource = { title: "x" };
const correlation = { title: "c", correlation: { type: "event_count", rules: ["a"] } };

/** A step from YAML, so the cases read like pipelines. */
const step = (text: string) => yaml.load(text) as Record<string, unknown>;

// Expected values were compared once with pySigma 2.5's ProcessingItem
// match_rule_conditions / match_field_name on the same steps and rules (all
// agree; the processing_state cases need a pipeline, so only the definite
// part was checked). undefined = we can't tell without pySigma.
const RULE_CASES: [string, string, Record<string, unknown>, Maybe][] = [
  ["no conditions", "type: x", winProc, true],
  ["empty condition list", "rule_conditions: []", winProc, true],
  ["logsource match", "rule_conditions: [{type: logsource, product: windows, category: process_creation}]", winProc, true],
  ["logsource product only", "rule_conditions: [{type: logsource, product: windows}]", winProc, true],
  ["logsource other product", "rule_conditions: [{type: logsource, product: windows}]", linuxProc, false],
  ["logsource other category", "rule_conditions: [{type: logsource, category: network_connection}]", winProc, false],
  ["logsource service vs category rule", "rule_conditions: [{type: logsource, service: security}]", winProc, false],
  ["logsource service", "rule_conditions: [{type: logsource, product: windows, service: security}]", winSecurity, true],
  ["logsource is case sensitive", "rule_conditions: [{type: logsource, product: Windows}]", winProc, false],
  ["logsource vs rule without logsource", "rule_conditions: [{type: logsource, product: windows}]", noLogsource, false],
  ["two conditions, and", "rule_conditions: [{type: logsource, product: windows}, {type: tag, tag: attack.t1059}]", winProc, true],
  ["two conditions, and, one fails", "rule_conditions: [{type: logsource, product: windows}, {type: tag, tag: attack.t1003}]", winProc, false],
  [
    "two conditions, or",
    "rule_cond_op: or\nrule_conditions: [{type: logsource, product: linux}, {type: tag, tag: attack.t1059}]",
    winProc,
    true,
  ],
  [
    "two conditions, or, both fail",
    "rule_cond_op: or\nrule_conditions: [{type: logsource, product: linux}, {type: tag, tag: attack.t1003}]",
    winProc,
    false,
  ],
  ["negated", "rule_cond_not: true\nrule_conditions: [{type: logsource, product: windows}]", winProc, false],
  ["negated, other product", "rule_cond_not: true\nrule_conditions: [{type: logsource, product: windows}]", linuxProc, true],
  ["tag", "rule_conditions: [{type: tag, tag: attack.execution}]", winProc, true],
  ["tag missing", "rule_conditions: [{type: tag, tag: attack.execution}]", winSecurity, false],
  ["rule id", `rule_conditions: [{type: rule_attribute, attribute: id, value: "${winProc.id}"}]`, winProc, true],
  ["rule id, other rule", "rule_conditions: [{type: rule_attribute, attribute: id, value: other}]", winProc, false],
  ["status ne", "rule_conditions: [{type: rule_attribute, attribute: status, value: stable, op: ne}]", winProc, true],
  ["level gte", "rule_conditions: [{type: rule_attribute, attribute: level, value: high, op: gte}]", winProc, undefined],
  ["is_sigma_rule", "rule_conditions: [{type: is_sigma_rule}]", winProc, true],
  ["is_sigma_rule on a correlation", "rule_conditions: [{type: is_sigma_rule}]", correlation, false],
  ["is_sigma_correlation_rule", "rule_conditions: [{type: is_sigma_correlation_rule}]", correlation, true],
  ["processing state", "rule_conditions: [{type: processing_state, key: k, val: v}]", winProc, undefined],
  ["unknown and false", "rule_conditions: [{type: processing_state, key: k, val: v}, {type: logsource, product: linux}]", winProc, false],
  ["unknown or true", "rule_cond_op: or\nrule_conditions: [{type: processing_state, key: k, val: v}, {type: logsource, product: windows}]", winProc, true],
  ["unknown and true", "rule_conditions: [{type: processing_state, key: k, val: v}, {type: logsource, product: windows}]", winProc, undefined],
  [
    "expression",
    "rule_cond_expr: win and not lin\nrule_conditions: {win: {type: logsource, product: windows}, lin: {type: logsource, product: linux}}",
    winProc,
    true,
  ],
  [
    "expression with parentheses",
    "rule_cond_expr: (lin or sec) and win\nrule_conditions: {win: {type: logsource, product: windows}, lin: {type: logsource, product: linux}, sec: {type: logsource, service: security}}",
    winSecurity,
    true,
  ],
  [
    "expression, false",
    "rule_cond_expr: (lin or sec) and win\nrule_conditions: {win: {type: logsource, product: windows}, lin: {type: logsource, product: linux}, sec: {type: logsource, service: security}}",
    winProc,
    false,
  ],
  ["expression naming a missing id", "rule_cond_expr: a and b\nrule_conditions: {a: {type: is_sigma_rule}}", winProc, undefined],
  ["expression that doesn't parse", "rule_cond_expr: (a\nrule_conditions: {a: {type: is_sigma_rule}}", winProc, undefined],
  ["detection item conditions", "detection_item_conditions: [{type: match_string, cond: any, pattern: x}]", winProc, undefined],
  ["conditions not a list", "rule_conditions: logsource", winProc, undefined],
];

describe("stepAppliesToRule", () => {
  it.each(RULE_CASES)("%s", (_name, text, rule, expected) => {
    expect(stepAppliesToRule(step(text), rule)).toBe(expected);
  });

  it.each([[null], ["x"], [1], [[]]])("can't tell for a step that isn't a mapping (%j)", (value) => {
    expect(stepAppliesToRule(value, winProc)).toBeUndefined();
  });
});

const FIELD_CASES: [string, string, string, Maybe][] = [
  ["no conditions", "type: x", "Image", true],
  ["include, listed", "field_name_conditions: [{type: include_fields, fields: [Image, User]}]", "Image", true],
  ["include, not listed", "field_name_conditions: [{type: include_fields, fields: [User]}]", "Image", false],
  ["include, one field as a string", "field_name_conditions: [{type: include_fields, fields: Image}]", "Image", true],
  ["include is case sensitive", "field_name_conditions: [{type: include_fields, fields: [image]}]", "Image", false],
  ["include, regex", "field_name_conditions: [{type: include_fields, fields: ['Im.*'], mode: re}]", "Image", true],
  ["include, regex is anchored", "field_name_conditions: [{type: include_fields, fields: ['mage'], mode: re}]", "Image", false],
  ["include, bad regex", "field_name_conditions: [{type: include_fields, fields: ['('], mode: re}]", "Image", undefined],
  ["exclude, listed", "field_name_conditions: [{type: exclude_fields, fields: [Image]}]", "Image", false],
  ["exclude, not listed", "field_name_conditions: [{type: exclude_fields, fields: [User]}]", "Image", true],
  ["negated include", "field_name_cond_not: true\nfield_name_conditions: [{type: include_fields, fields: [Image]}]", "Image", false],
  [
    "or",
    "field_name_cond_op: or\nfield_name_conditions: [{type: include_fields, fields: [A]}, {type: include_fields, fields: [Image]}]",
    "Image",
    true,
  ],
  ["dotted names", "field_name_conditions: [{type: include_fields, fields: [process.command_line]}]", "process.command_line", true],
  ["regex dot is a wildcard", "field_name_conditions: [{type: include_fields, fields: ['process.name'], mode: re}]", "processXname", true],
  ["processing state", "field_name_conditions: [{type: processing_item_applied, processing_item_id: x}]", "Image", undefined],
];

describe("stepAppliesToField", () => {
  it.each(FIELD_CASES)("%s", (_name, text, field, expected) => {
    expect(stepAppliesToField(step(text), field)).toBe(expected);
  });
});

describe("ruleLogsource", () => {
  it.each([
    [{ logsource: { product: "windows", category: "process_creation" } }, { product: "windows", category: "process_creation" }],
    [{ logsource: { product: "windows", definition: "x" } }, { product: "windows" }],
    [{ logsource: { product: "", category: null } }, {}],
    [{ logsource: { product: 1 } }, {}],
    [{ logsource: "windows" }, {}],
    [{}, {}],
  ])("%j → %j", (rule, expected) => expect(ruleLogsource(rule)).toEqual(expected));
});
