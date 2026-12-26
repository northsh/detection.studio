import { describe, it, expect } from "bun:test";
import { checkCondition, conditionIdentifiers, validateSigmaRule } from "@/lib/sigma/autocomplete/validateRule";
import sigmaCorrelationTemplate from "@/templates/CorrelationRules/EventCountTemplate";
import valueCountTemplate from "@/templates/CorrelationRules/ValueCountTemplate";
import temporalTemplate from "@/templates/CorrelationRules/TemporalTemplate";
import sigmaFilterTemplate from "@/templates/SigmaFilterTemplate";
import sigmaTemplate from "@/templates/SigmaRuleTemplate";
import sigmaFileEventTemplate from "@/templates/SigmaFileEventTemplate";

const rule = (condition: string, extra = "") => `title: Test
logsource:
  product: windows
detection:
  selection:
    Image: a
  filter_main:
    User: b
  filter_optional:
    User: c
${extra}  condition: ${condition}
`;

describe("conditionIdentifiers", () => {
  it.each([
    ["selection and not filter_main", ["selection", "filter_main"]],
    // Parentheses glued to identifiers used to be reported as "(filter_main".
    ["selection and not (filter_main or filter_optional)", ["selection", "filter_main", "filter_optional"]],
    ["(selection)", ["selection"]],
    // Any quantifier, not just "1".
    ["2 of selection*", []],
    ["all of them", []],
    // Keywords are case-insensitive.
    ["selection AND NOT filter_main", ["selection", "filter_main"]],
    // Legacy aggregation suffix is not an identifier list.
    ["selection | count() by User > 5", ["selection"]],
  ])("%s", (condition, expected) => {
    expect(conditionIdentifiers(condition)).toEqual(expected);
  });
});

describe("validateSigmaRule", () => {
  it("accepts a rule whose condition groups identifiers with parentheses", () => {
    expect(validateSigmaRule(rule("selection and not (filter_main or filter_optional)"))).toEqual({
      valid: true,
      errors: [],
    });
  });

  it("accepts a list of conditions", () => {
    const result = validateSigmaRule(rule("\n    - selection\n    - filter_main"));
    expect(result).toEqual({ valid: true, errors: [] });
  });

  it("reports identifiers missing from the detection section", () => {
    const result = validateSigmaRule(rule("selection and not missing_one"));
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual(["Condition references undefined search identifier: missing_one"]);
  });

  it.each(["just a string", "- a\n- b", "~"])("reports a non-mapping document instead of throwing (%j)", (input) => {
    expect(validateSigmaRule(input)).toEqual({
      valid: false,
      errors: ["Rule must be a YAML mapping"],
    });
  });

  it("reports YAML syntax errors", () => {
    const result = validateSigmaRule("title: a\ntitle: b\n");
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toMatch(/^YAML parsing error: duplicated mapping key/);
  });
});

describe("checkCondition (pySigma condition grammar)", () => {
  const ids = ["selection", "selection_img", "selection_cli", "filter_main", "filter_optional_x", "_filt_internal", "sel-dash", "keywords"];

  it.each([
    "selection",
    "selection and not filter_main",
    "selection and not (filter_main or filter_optional_x)",
    "((selection))",
    "not not selection",
    "1 of selection_*",
    "any of selection_*",
    "all of selection_*",
    "1 of them",
    "all of them",
    "1 of selection",
    "all of filter_*",
    "1 of selection_* and not 1 of filter_*",
    "all of selection_* and not filter_main",
    "sel-dash or keywords",
    "1 of _filt_*",
    "selection\nand keywords",
    "1 of *",
    "1 of sel*",
  ])("accepts %j", (condition) => {
    expect(checkCondition(condition, ids)).toEqual([]);
  });

  it.each([
    ["selection AND keywords", /lower case \('and'\)/],
    ["NOT selection", /lower case \('not'\)/],
    ["selection Or keywords", /lower case \('or'\)/],
    ["2 of selection_*", /Invalid quantifier '2'/],
    ["one of selection_*", /Invalid quantifier 'one'/],
    ["selection_*", /needs '1 of' or 'all of'/],
    ["selection and", /ends unexpectedly/],
    ["and selection", /Unexpected 'and'/],
    ["(selection", /Missing '\)'/],
    ["selection)", /Unexpected '\)'/],
    ["selection keywords", /Unexpected 'keywords'/],
    ["1 of", /needs a search identifier pattern/],
    ["1 of (selection)", /needs a search identifier pattern/],
    ["selection | count() > 5", /pipe/],
    ["selection.x", /Invalid character '\.'/],
    ["1 of nomatch_*", /Selector '1 of nomatch_\*' doesn't match/],
    ["all of _nothing*", /doesn't match/],
    ["selection and missing", /undefined search identifier: missing/],
    ["", /ends unexpectedly/],
  ])("rejects %j", (condition, message) => {
    const errors = checkCondition(condition, ids);
    expect(errors).toContainEqual(expect.stringMatching(message));
  });

  it("does not let wildcard patterns pick up _-prefixed identifiers", () => {
    expect(checkCondition("1 of *", ["_filt_a"])).toEqual([expect.stringMatching(/doesn't match/)]);
    expect(checkCondition("1 of them", ["_filt_a"])).toEqual([expect.stringMatching(/doesn't match/)]);
  });
});

const CORRELATION = (body: string) => `title: Base
name: base
logsource:
  product: windows
detection:
  selection:
    EventID: 4625
  condition: selection
---
title: Correlation
correlation:
${body.replace(/^/gm, "  ")}
`;

describe("validateSigmaRule: correlation rules", () => {
  it.each([
    ["event_count", "type: event_count\nrules: base\ngroup-by: [User]\ntimespan: 5m\ncondition:\n  gte: 10"],
    ["event_count, group-by as a string", "type: event_count\nrules: [base]\ngroup-by: User\ntimespan: 1h\ncondition:\n  gt: 3"],
    ["value_count", "type: value_count\nrules: [base]\ntimespan: 15m\ncondition:\n  gte: 4\n  field: TargetUserName"],
    ["value_sum", "type: value_sum\nrules: [base]\ntimespan: 1d\ncondition:\n  gt: 1000\n  field: bytes"],
    ["value_avg with a float", "type: value_avg\nrules: [base]\ntimespan: 1w\ncondition:\n  lt: 2.5\n  field: bytes"],
    ["value_percentile", "type: value_percentile\nrules: [base]\ntimespan: 1M\ncondition:\n  gte: 100\n  field: bytes\n  percentile: 95"],
    ["value_median", "type: value_median\nrules: [base]\ntimespan: 1y\ncondition:\n  neq: 0\n  field: bytes"],
    ["temporal without condition", "type: temporal\nrules: [base, base]\ntimespan: 30s"],
    ["temporal_ordered", "type: temporal_ordered\nrules: [base, base]\ngroup-by: [Host]\ntimespan: 2m"],
    ["temporal with an expression and no rules", "type: temporal\ntimespan: 2m\ncondition: base and base"],
    ["generate", "type: event_count\nrules: base\ntimespan: 5m\ngenerate: true\ncondition:\n  eq: 1"],
  ])("accepts %s", (_label, body) => {
    expect(validateSigmaRule(CORRELATION(body))).toEqual({ valid: true, errors: [] });
  });

  it.each([
    ["an unknown type", "type: ordered_temporal\nrules: [base]\ntimespan: 5m", /Invalid correlation type: ordered_temporal/],
    ["no type", "rules: [base]\ntimespan: 5m\ncondition:\n  gte: 1", /correlation.type/],
    ["no rules for event_count", "type: event_count\ntimespan: 5m\ncondition:\n  gte: 1", /correlation.rules/],
    ["no timespan", "type: event_count\nrules: base\ncondition:\n  gte: 1", /correlation.timespan/],
    ["a timespan without unit", "type: event_count\nrules: base\ntimespan: 5\ncondition:\n  gte: 1", /Invalid timespan: 5/],
    ["a timespan with an unknown unit", "type: event_count\nrules: base\ntimespan: 5min\ncondition:\n  gte: 1", /Invalid timespan: 5min/],
    ["a zero timespan", "type: event_count\nrules: base\ntimespan: 0m\ncondition:\n  gte: 1", /Invalid timespan: 0m/],
    ["no condition for event_count", "type: event_count\nrules: base\ntimespan: 5m", /correlation.condition/],
    ["two operators", "type: event_count\nrules: base\ntimespan: 5m\ncondition:\n  gte: 1\n  lte: 5", /exactly one/],
    ["an unknown operator", "type: event_count\nrules: base\ntimespan: 5m\ncondition:\n  ge: 1", /exactly one/],
    [
      "an unknown condition key",
      "type: event_count\nrules: base\ntimespan: 5m\ncondition:\n  gte: 1\n  fields: x",
      /Unknown correlation condition keys: fields/,
    ],
    ["value_count without field", "type: value_count\nrules: base\ntimespan: 5m\ncondition:\n  gte: 1", /needs correlation.condition.field/],
    ["value_sum without field", "type: value_sum\nrules: base\ntimespan: 5m\ncondition:\n  gte: 1", /needs correlation.condition.field/],
    ["a string condition on event_count", "type: event_count\nrules: base\ntimespan: 5m\ncondition: base", /only works with temporal/],
    ["a non-numeric threshold", "type: event_count\nrules: base\ntimespan: 5m\ncondition:\n  gte: many", /must be a number/],
    ["generate as a string", "type: temporal\nrules: [base]\ntimespan: 5m\ngenerate: 'yes'", /generate must be true or false/],
    ["a non-string rule reference", "type: event_count\nrules: [1]\ntimespan: 5m\ncondition:\n  gte: 1", /must be a rule id or name/],
  ])("rejects %s", (_label, body, message) => {
    const result = validateSigmaRule(CORRELATION(body));
    expect(result.valid).toBe(false);
    expect(result.errors).toContainEqual(expect.stringMatching(message));
    expect(result.errors.every((e) => e.startsWith("Document 2: "))).toBe(true);
  });

  it.each([
    ["the event count template", sigmaCorrelationTemplate()],
    ["the value count template", valueCountTemplate()],
    ["the temporal template", temporalTemplate()],
  ])("accepts %s", (_label, text) => {
    expect(validateSigmaRule(text)).toEqual({ valid: true, errors: [] });
  });
});

describe("validateSigmaRule: filters", () => {
  const filter = (body: string, logsource = "logsource:\n  product: windows\n") => `title: Filter\n${logsource}filter:\n${body.replace(/^/gm, "  ")}\n`;

  it.each([
    ["a list of rules", "rules:\n  - 5f3c1c2a-1111-4222-8333-944455556666\nselection:\n  User: x\ncondition: not selection"],
    ["rules: any", "rules: any\nselection:\n  User: x\ncondition: not selection"],
    ["several selections", "rules: [a]\nsel_a:\n  User: x\nsel_b:\n  User: y\ncondition: not 1 of sel_*"],
  ])("accepts %s", (_label, body) => {
    expect(validateSigmaRule(filter(body))).toEqual({ valid: true, errors: [] });
  });

  it.each([
    ["no rules", "selection:\n  User: x\ncondition: not selection", /filter.rules/],
    ["a list of conditions", "rules: any\nselection:\n  User: x\ncondition:\n  - not selection", /single string/],
    ["an undefined identifier", "rules: any\nselection:\n  User: x\ncondition: not other", /undefined search identifier: other/],
  ])("rejects %s", (_label, body, message) => {
    expect(validateSigmaRule(filter(body)).errors).toContainEqual(expect.stringMatching(message));
  });

  it("rejects a filter without a log source", () => {
    expect(validateSigmaRule(filter("rules: any\nselection:\n  User: x\ncondition: not selection", "")).errors).toEqual(["Missing required field: logsource"]);
  });

  it("accepts the filter template", () => {
    const text = sigmaFilterTemplate({ id: "f", name: "r", type: "sigma", content: sigmaTemplate() });
    expect(validateSigmaRule(text)).toEqual({ valid: true, errors: [] });
  });
});

describe("validateSigmaRule: rules", () => {
  it.each([
    ["the rule template", sigmaTemplate()],
    ["the file event template", sigmaFileEventTemplate()],
    ["a timeframe next to the selections", rule("selection", "  timeframe: 5m\n")],
    ["1 of filter_*", rule("selection and not 1 of filter_*")],
    ["a list of conditions", rule("\n    - selection\n    - 1 of filter_*")],
    [
      "a global action document",
      "action: global\ntitle: G\nlogsource:\n  product: windows\n---\ndetection:\n  a:\n    X: 1\n  condition: a\n---\ndetection:\n  b:\n    Y: 1\n  condition: b\n",
    ],
    ["comments and an empty trailing document", `# leading comment\n${rule("selection")}---\n# nothing\n`],
    [
      "anchors and aliases",
      "title: T\nlogsource: &ls\n  product: windows\ndetection:\n  selection: &sel\n    A: 1\n  other: *sel\n  condition: selection or other\n",
    ],
    ["flow style", "{title: T, logsource: {product: windows}, detection: {selection: {A: 1}, condition: selection}}"],
  ])("accepts %s", (_label, text) => {
    expect(validateSigmaRule(text)).toEqual({ valid: true, errors: [] });
  });

  it.each([
    ["only a timeframe", "title: T\nlogsource:\n  product: windows\ndetection:\n  timeframe: 5m\n  condition: selection\n", /At least one search identifier/],
    ["a selector matching nothing", rule("1 of nothing_*"), /doesn't match any/],
    ["upper-case operators", rule("selection AND NOT filter_main"), /lower case/],
    ["a numeric quantifier", rule("2 of filter_*"), /Invalid quantifier '2'/],
    ["the legacy aggregation", rule("selection | count() by User > 5"), /pipe/],
    ["a logsource that is not a mapping", "title: T\nlogsource: windows\ndetection:\n  a:\n    X: 1\n  condition: a\n", /Logsource must be a YAML mapping/],
    ["a second document with a bad level", `${rule("selection")}---\n${rule("selection")}level: severe\n`, /^Document 2: Invalid level value: severe/],
    ["an unknown action", "action: merge\ntitle: x\n", /Unknown collection action: merge/],
  ])("rejects %s", (_label, text, message) => {
    const result = validateSigmaRule(text);
    expect(result.valid).toBe(false);
    expect(result.errors).toContainEqual(expect.stringMatching(message));
  });
});

describe("validateSigmaRule: YAML as pySigma reads it", () => {
  it.each([
    [
      "a merge key in a selection",
      "title: T\nlogsource:\n  product: windows\ndetection:\n  base: &base\n    A: 1\n  selection:\n    <<: *base\n    B: 2\n  condition: selection and base\n",
    ],
    ["a merge key for the logsource", "title: T\nx: &ls\n  product: windows\nlogsource:\n  <<: *ls\ndetection:\n  s:\n    A: 1\n  condition: s\n"],
  ])("accepts %s", (_label, text) => {
    expect(validateSigmaRule(text)).toEqual({ valid: true, errors: [] });
  });

  it.each(["", "# just a comment\n", "---\n"])("reports an empty file (%j) as not a rule", (text) => {
    expect(validateSigmaRule(text)).toEqual({ valid: false, errors: ["Rule must be a YAML mapping"] });
  });
});

describe("values and modifiers (pySigma 2.5.0 refuses the same ones)", () => {
  const errors = (item: string) => validateSigmaRule(`title: T\nlogsource:\n  product: windows\ndetection:\n  sel:\n    A${item}\n  condition: sel\n`).errors;

  it.each([
    "|cidr: 10.0.0.0/8",
    "|cidr: 10.0.0.1",
    "|cidr: 0.0.0.0/0",
    "|cidr: 2001:db8::/32",
    "|cidr: ::1/128",
    "|cidr: 10.0.0.0/255.0.0.0",
    "|re|i|m: a",
    "|re|all: [a, b]",
    "|gt: 5",
    "|gt: 1_000",
    "|exists: yes",
    "|contains: '5'",
    "|fieldref: B",
    ": 5",
    ": ~",
  ])("accepts A%s", (item) => {
    expect(errors(item)).toEqual([]);
  });

  it.each([
    ["|cidr: 10.0.0.5/8", /bits set after \/8/],
    ["|cidr: 2001:db8::1/32", /bits set after \/32/],
    ["|cidr: 10.0.0.0/33", /prefix length \(0 to 32\)/],
    ["|cidr: 1::2::3/64", /not a network/],
    ["|cidr: [10.0.0.0/8, x]", /^x is not a network/],
    ["|i: a", /setting of 're'/],
    ["|contains|re: a", /'re' goes first/],
    ["|re|cased: a", /does not take 'cased'/],
    ["|re: 5", /Put 5 in quotes/],
    ["|contains: [a, 5]", /Put 5 in quotes/],
    ["|contains: ~", /value is empty/],
    ["|gt: '5'", /Remove the quotes around 5/],
    ["|gt: abc", /needs a number, not 'abc'/],
    ["|exists: maybe", /true or false/],
    ["|Contains: a", /Did you mean 'contains'/],
    ["|: a", /no modifier after it/],
    [": {b: 1}", /mapping or a list/],
  ])("rejects A%s", (item, message) => {
    expect(errors(item)).toEqual([expect.stringMatching(message)]);
  });
});
