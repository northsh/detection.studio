import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { DROP_STEP_ID, dropFieldPipeline, exclusionFilter, ruleInfo, sampleValues, sigmaLiteral, withRuleId, type Exclusion } from "@/lib/fieldFilter";
import { valueRange } from "@/lib/reveal";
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
    expect<unknown>(step.field_name_conditions).toEqual([{ type: "include_fields", fields: ["CommandLine", "process.command_line"] }]);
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

type Filter = { logsource: Record<string, unknown>; filter: Record<string, unknown> & { rules: unknown; condition: string } };
const filterOf = (content: string) => yaml.load(content) as Filter;
const exclude = (value: string, modifier: Exclusion["modifier"] = "equals", existing?: string) =>
  exclusionFilter(rule, { field: "F", modifier, value }, existing);

describe("exclusion values", () => {
  it.each([
    ["4689", 4689],
    ["0", 0],
    ["-12", -12],
    // Not canonical integers: as numbers they would not match the text
    ["007", "007"],
    ["-0", "-0"],
    ["+5", "+5"],
    ["1e3", "1e3"],
    ["0x1F", "0x1F"],
    ["1234567890123456", "1234567890123456"],
    ["4.5", "4.5"],
    ["", ""],
    ["true", "true"],
    ["null", "null"],
    ["~", "~"],
    ["yes", "yes"],
  ])("%j reads back as %j", (value, expected) => {
    expect(filterOf(exclude(value)).filter.selection).toEqual([{ F: expected }]);
  });

  // pySigma reads `*`, `?` as wildcards and `\` before them (or itself) as an escape
  it.each([
    ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\cmd.exe"],
    ["\\\\server\\share", "\\\\\\server\\share"],
    ["a*b", "a\\*b"],
    ["what?", "what\\?"],
    ["a\\*b", "a\\\\\\*b"],
    ["end\\", "end\\"],
    ["C:\\temp\\*", "C:\\temp\\\\\\*"],
    ["plain", "plain"],
    ["ünïcødé ✓", "ünïcødé ✓"],
  ])("equals %j is written as the Sigma literal %j", (value, expected) => {
    expect(sigmaLiteral(value)).toBe(expected);
    expect(filterOf(exclude(value)).filter.selection).toEqual([{ F: expected }]);
  });

  it.each(["contains", "startswith", "endswith"] as const)("%s values are literal too", (modifier) => {
    expect(filterOf(exclude("*.exe", modifier)).filter.selection).toEqual([{ [`F|${modifier}`]: "\\*.exe" }]);
  });

  it("regex values are left as they are", () => {
    expect(filterOf(exclude("^a.*\\\\b?$", "re")).filter.selection).toEqual([{ "F|re": "^a.*\\\\b?$" }]);
  });
});

describe("exclusionFilter on an existing filter", () => {
  const base = () => exclude("first");

  it.each([
    // [rules in the existing filter, rules after adding]
    [["other-id"], ["other-id", rule.id]],
    [[rule.id], [rule.id]],
    ["other-id", ["other-id", rule.id]],
    [rule.id, rule.id],
    ["any", "any"],
    ["ANY", "ANY"],
    // An empty list is "any" to pySigma: don't narrow it to one rule
    [[], []],
    [undefined, [rule.id]],
  ])("rules %j become %j", (rules, expected) => {
    const doc = filterOf(base());
    if (rules === undefined) delete doc.filter.rules;
    else doc.filter.rules = rules;
    expect(filterOf(exclude("second", "equals", yaml.dump(doc))).filter.rules).toEqual(expected);
  });

  it.each([
    // [filter logsource, rule logsource, kept?]
    [{ category: "process_creation" }, { category: "process_creation", product: "windows" }, true],
    [{ product: "windows" }, { category: "process_creation", product: "windows" }, true],
    [{ category: "process_creation", product: "windows" }, { category: "process_creation", product: "windows" }, true],
    [{ category: "file_event" }, { category: "process_creation", product: "windows" }, false],
    [{ category: "process_creation", product: "linux" }, { category: "process_creation", product: "windows" }, false],
    [{ category: "process_creation", service: "sysmon" }, { category: "process_creation" }, false],
  ])("a filter on %j, a rule on %j: filter logsource kept %s", (filterLogsource, ruleLogsource, kept) => {
    const doc = filterOf(base());
    doc.logsource = filterLogsource;
    const next = filterOf(exclusionFilter({ ...rule, logsource: ruleLogsource }, { field: "F", modifier: "equals", value: "x" }, yaml.dump(doc)));
    expect(next.logsource).toEqual(kept ? filterLogsource : ruleLogsource);
  });

  it.each([
    // [condition edited by hand, condition after adding, selection key the value went in]
    ["not selection", "not selection", "selection"],
    ["not selection and not other", "(not selection and not other) and not exclusions", "exclusions"],
    ["not other", "not other", "other"],
    ["sel_a or not sel_b", "(sel_a or not sel_b) and not exclusions", "exclusions"],
    ["(not selection) and not exclusions", "(not selection) and not exclusions", "exclusions"],
    ["(a) or (b) and not exclusions", "((a) or (b) and not exclusions) and not exclusions_2", "exclusions_2"],
  ])("condition %j becomes %j", (condition, expected, key) => {
    const doc = filterOf(base());
    doc.filter.condition = condition;
    if (condition.includes("other")) doc.filter.other = { G: "kept" };
    if (/\bexclusions\b/.test(condition)) doc.filter.exclusions = [{ H: "kept" }];
    const next = filterOf(exclude("added", "equals", yaml.dump(doc)));
    expect(next.filter.condition).toBe(expected);
    expect(next.filter[key]).toContainEqual({ F: "added" });
    // Nothing the user wrote is lost
    expect(next.filter.selection).toEqual(key === "selection" ? [{ F: "first" }, { F: "added" }] : [{ F: "first" }]);
    if (condition.includes("other")) expect(next.filter.other).toEqual(key === "other" ? [{ G: "kept" }, { F: "added" }] : { G: "kept" });
  });

  it.each(["filter:\n  rules: [x\n", "title: [unclosed\n", "a: b\n  c: d\n"])("refuses to overwrite a filter that doesn't parse: %j", (existing) => {
    expect(() => exclude("x", "equals", existing)).toThrow(/YAML error/);
  });

  it.each(["", "   \n", "just text\n", "- a list\n", "title: not a filter\n"])("starts a new filter from %j", (existing) => {
    const doc = filterOf(exclude("x", "equals", existing));
    expect(doc.filter).toEqual({ rules: [rule.id], selection: [{ F: "x" }], condition: "not selection" });
  });

  it("reads YAML anchors, aliases and flow style", () => {
    const existing = [
      "title: t",
      "logsource: &ls {category: process_creation}",
      "filter:",
      "  rules: [" + rule.id + "]",
      "  selection: [{F: &v first}, {G: *v}]",
      "  condition: not selection",
    ].join("\n");
    const doc = filterOf(exclude("second", "equals", existing));
    expect(doc.filter.selection).toEqual([{ F: "first" }, { G: "first" }, { F: "second" }]);
    expect(doc.logsource).toEqual({ category: "process_creation" });
  });

  it("a repeated exclusion is not duplicated and ends up last, where the editor selects the key", () => {
    let text = exclude("CHANGE_ME");
    text = exclude("bob", "equals", text);
    text = exclude("CHANGE_ME", "equals", text);
    expect(filterOf(text).filter.selection).toEqual([{ F: "bob" }, { F: "CHANGE_ME" }]);
    const range = valueRange(text, "F")!;
    expect(text.slice(...range)).toBe("CHANGE_ME");
  });

  it.each(["a", "007", "*", "\\\\srv\\x", "4688"])("adding %j twice is idempotent", (value) => {
    const once = exclude(value, "equals", base());
    expect(exclude(value, "equals", once)).toBe(once);
  });
});

describe("withRuleId", () => {
  it.each([
    ["title: T\nlevel: low\n", "title: T\nid: X\nlevel: low\n"],
    ["level: low\ntitle: T\n", "level: low\ntitle: T\nid: X\n"],
    ["level: low\n", "id: X\nlevel: low\n"],
    // Block scalars and multi-line titles: after the whole value
    ["title: >\n  Long\n  title\nlevel: low\n", "title: >\n  Long\n  title\nid: X\nlevel: low\n"],
    ["title: |\n  Line\n\n  more\nlevel: low\n", "title: |\n  Line\n\n  more\nid: X\nlevel: low\n"],
    ["title: A very\n  long title\nlevel: low\n", "title: A very\n  long title\nid: X\nlevel: low\n"],
    ["title: T\n\nlevel: low\n", "title: T\nid: X\n\nlevel: low\n"],
    // An id that's there but empty or not a string is filled in, not repeated
    ["title: T\nid:\nlevel: low\n", "title: T\nid: X\nlevel: low\n"],
    ["title: T\nid: 123\nlevel: low\n", "title: T\nid: X\nlevel: low\n"],
    ["title: T\nid: # todo\nlevel: low\n", "title: T\nid: X\nlevel: low\n"],
    ["title: T\nid:\n  - a\nlevel: low\n", "title: T\nid: X\nlevel: low\n"],
    // Nested ids and titles are not the rule's
    ["logsource:\n  title: x\n  id: 1\nlevel: low\n", "id: X\nlogsource:\n  title: x\n  id: 1\nlevel: low\n"],
    ["description: |\n  title: in text\ntitle: T\n", "description: |\n  title: in text\ntitle: T\nid: X\n"],
    // Documents: only the first one's
    ["---\nlevel: low\n", "---\nid: X\nlevel: low\n"],
    ["# comment\n---\nlevel: low\n---\ntitle: second\n", "# comment\n---\nid: X\nlevel: low\n---\ntitle: second\n"],
    ["level: low\n---\ntitle: second\n", "id: X\nlevel: low\n---\ntitle: second\n"],
    ["title: T\r\nlevel: low\r\n", "title: T\r\nid: X\r\nlevel: low\r\n"],
  ])("%j becomes %j", (content, expected) => {
    expect(withRuleId(content, "X")).toBe(expected);
  });

  it.each([
    "title: >\n  Long\n  title\nlogsource:\n  product: windows\n",
    "title: T\nid:\nlogsource:\n  product: windows\n",
    "title: T\nid: 42\nlogsource:\n  product: windows\n",
    "---\nlogsource:\n  product: windows\n",
    "title: 'It''s: quoted'\nlogsource:\n  product: windows\n",
  ])("the rule %j then has the id and keeps its title and logsource", (content) => {
    const before = yaml.load(content) as { title?: unknown };
    const info = ruleInfo(withRuleId(content, "X"));
    expect(info).toEqual({ id: "X", title: typeof before.title === "string" ? before.title : undefined, logsource: { product: "windows" } });
  });
});

describe("dropFieldPipeline on an existing pipeline", () => {
  it("keeps the step on the rule when its id changed", () => {
    const first = dropFieldPipeline({ id: "old-id" }, ["A"]);
    const next = dropFieldPipeline(rule, ["B"], first);
    expect(steps(next)[0].rule_conditions).toEqual([{ type: "rule_attribute", attribute: "id", value: rule.id }]);
    expect(steps(next)[0].field_name_conditions[0].fields).toEqual(["A", "B"]);
    expect(validatePipeline(next)).toEqual([]);
  });

  it("keeps steps added by hand when the drop step was removed", () => {
    const existing = "name: mine\npriority: 5\ntransformations:\n  - id: keep\n    type: field_name_prefix\n    prefix: x.\n";
    const next = dropFieldPipeline(rule, ["A"], existing);
    const doc = yaml.load(next) as { name: string; priority: number; transformations: Step[] };
    expect(doc.name).toBe("mine");
    expect(doc.priority).toBe(5);
    expect(doc.transformations.map((s) => s.id)).toEqual(["keep", DROP_STEP_ID]);
    expect(validatePipeline(next)).toEqual([]);
  });

  it("adds a step when the drop step has no include_fields condition, once", () => {
    const existing = yaml.dump({
      name: "p",
      transformations: [{ id: DROP_STEP_ID, type: "drop_detection_item", field_name_conditions: [{ type: "exclude_fields", fields: ["Z"] }] }],
    });
    const once = dropFieldPipeline(rule, ["A"], existing);
    const twice = dropFieldPipeline(rule, ["B"], once);
    expect(steps(twice)).toHaveLength(2);
    expect(steps(twice)[1].field_name_conditions[0].fields).toEqual(["A", "B"]);
  });

  it.each(["name: x\ntransformations: [\n", "transformations:\n  - id: a\n   type: b\n"])(
    "refuses to overwrite a pipeline that doesn't parse: %j",
    (existing) => {
      expect(() => dropFieldPipeline(rule, ["A"], existing)).toThrow(/YAML error/);
    },
  );

  it.each([
    [["A"], ["A"], ["A"]],
    [["A", "A"], ["A"], ["A"]],
    [["A"], ["B", "A"], ["A", "B"]],
    [["process.name", "@timestamp", "$x"], ["Ünïcode"], ["process.name", "@timestamp", "$x", "Ünïcode"]],
  ])("fields %j then %j give %j, a valid pipeline", (first, second, expected) => {
    const next = dropFieldPipeline(rule, second, dropFieldPipeline(rule, first));
    expect(steps(next)[0].field_name_conditions[0].fields).toEqual(expected);
    expect(validatePipeline(next)).toEqual([]);
  });

  it("reads a single field written as a string", () => {
    const existing = dropFieldPipeline(rule, ["A"]).replace(/fields:\n\s+- A/, "fields: A");
    expect(steps(dropFieldPipeline(rule, ["B"], existing))[0].field_name_conditions[0].fields).toEqual(["A", "B"]);
  });
});

describe("sampleValues", () => {
  const events = (...e: unknown[]) => JSON.stringify(e);
  it.each([
    ["lists count each value", events({ T: ["a", "b"] }, { T: ["b"] }), "T", ["b", "a"]],
    ["nested lists", events({ p: { t: ["x", 1] } }), "p.t", ["x", "1"]],
    ["objects in lists are skipped", events({ T: [{ a: 1 }, "s", null] }), "T", ["s"]],
    ["numbers and booleans as text", events({ N: 1 }, { N: true }, { N: 1 }), "N", ["1", "true"]],
    ["flat dotted keys first", events({ "a.b": "flat", a: { b: "nested" } }), "a.b", ["flat"]],
    ["nested when no flat key", events({ a: { b: "nested" } }), "a.b", ["nested"]],
    ["null and missing skipped", events({ F: null }, {}, { F: "" }), "F", [""]],
    ["one object", JSON.stringify({ F: "one" }), "F", ["one"]],
    ["NDJSON with bad lines", '{"F":"a"}\nnot json\n\n{"F":"a"}\n{"F":"b"}', "F", ["a", "b"]],
    ["unicode", events({ F: "ü" }, { F: "ü" }, { F: "✓" }), "F", ["ü", "✓"]],
    ["case-sensitive field names", events({ f: "lower" }), "F", []],
  ])("%s", (_, json, field, expected) => {
    expect(sampleValues(json, field)).toEqual(expected);
  });

  it.each([null, undefined, "", "[]", "{}", "42", '"text"'])("no values in %j", (json) => {
    expect(sampleValues(json, "F")).toEqual([]);
  });

  it("stops at the limit", () => {
    const many = JSON.stringify(Array.from({ length: 30 }, (_, i) => ({ F: `v${i}` })));
    expect(sampleValues(many, "F", 5)).toHaveLength(5);
  });
});

describe("an exclusion of several fields", () => {
  it("is one entry, so an event must meet them all to be dropped", () => {
    const text = exclusionFilter({ id: "r1", logsource: { product: "linux" } }, [
      { field: "User", modifier: "equals", value: "backup" },
      { field: "CommandLine", modifier: "endswith", value: "| sh" },
    ]);
    const doc = yaml.load(text) as { filter: { selection: unknown[]; condition: string } };
    expect(doc.filter.selection).toEqual([{ User: "backup", "CommandLine|endswith": "| sh" }]);
    expect(doc.filter.condition).toBe("not selection");
  });
});
