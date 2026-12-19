import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { planRename, parseRule, suggestName, RENAME_FILE, type RenamePlan } from "@/lib/renamePipeline";
import { stepAppliesToRule } from "@/lib/ruleConditions";
import { valueRange } from "@/lib/reveal";
import { validatePipeline } from "@/lib/sigma/validatePipeline";

type Step = { id?: string; type: string; rule_conditions?: Record<string, string>[]; mapping: Record<string, string> };
const stepsOf = (content: string) => (yaml.load(content) as { transformations: Step[] }).transformations;
const contentOf = (plan: RenamePlan) => (plan.kind === "existing" ? "" : plan.content);

const rule = (logsource: Record<string, string>, extra: Record<string, unknown> = {}) => ({ title: "r", logsource, ...extra });
const WIN_PROC = rule({ product: "windows", category: "process_creation" });
const LINUX_PROC = rule({ product: "linux", category: "process_creation" });
const WIN_NET = rule({ product: "windows", category: "network_connection" });
const WIN_SEC = rule({ product: "windows", service: "security" });
const NO_LOGSOURCE = { title: "r" };

const file = (id: string, name: string, content: string) => ({ id, name, content });
const pipeline = (...steps: string[]) => `name: p\ntransformations:\n${steps.join("")}`;
const mappingStep = (mapping: string, extra = "") => `  - type: field_name_mapping\n${extra}    mapping:\n      ${mapping}\n`;

describe("planRename: a new rename is scoped to the rule's logsource", () => {
  it.each([
    [WIN_PROC, "windows / process_creation rules", "rename_windows_process_creation", { type: "logsource", product: "windows", category: "process_creation" }],
    [LINUX_PROC, "linux / process_creation rules", "rename_linux_process_creation", { type: "logsource", product: "linux", category: "process_creation" }],
    [WIN_SEC, "windows / security rules", "rename_windows_security", { type: "logsource", product: "windows", service: "security" }],
    [rule({ category: "proxy" }), "proxy rules", "rename_proxy", { type: "logsource", category: "proxy" }],
    [
      rule({ product: "aws", service: "cloudtrail" }),
      "aws / cloudtrail rules",
      "rename_aws_cloudtrail",
      { type: "logsource", product: "aws", service: "cloudtrail" },
    ],
    [
      rule({ product: "m365", service: "threat-detection" }),
      "m365 / threat-detection rules",
      "rename_m365_threat_detection",
      { type: "logsource", product: "m365", service: "threat-detection" },
    ],
  ])("%j", (r, scope, id, condition) => {
    const plan = planRename([], "CommandLine", "CommandLine", "command_line", { rule: r });
    expect(plan.kind).toBe("create");
    expect(plan.scope).toBe(scope);
    const [step] = stepsOf(contentOf(plan));
    expect(step).toEqual({ id, type: "field_name_mapping", rule_conditions: [condition], mapping: { CommandLine: "command_line" } });
    expect(validatePipeline(contentOf(plan))).toEqual([]);
    // The step applies to this rule and not to rules from elsewhere
    expect(stepAppliesToRule(step, r)).toBe(true);
    for (const other of [WIN_PROC, LINUX_PROC, WIN_NET, WIN_SEC].filter((o) => o !== r)) {
      expect(stepAppliesToRule(step, other)).toBe(Object.entries(r.logsource).every(([k, v]) => (other.logsource as Record<string, string>)[k] === v));
    }
  });

  it.each([NO_LOGSOURCE, rule({}), { title: "r", logsource: "windows" }, { title: "r", logsource: { definition: "x" } }])(
    "a rule without a usable logsource renames for every rule (%j)",
    (r) => {
      const plan = planRename([], "CommandLine", "CommandLine", "command_line", { rule: r });
      expect(plan.scope).toBe("every rule");
      expect(stepsOf(contentOf(plan))).toEqual([{ id: "rename", type: "field_name_mapping", mapping: { CommandLine: "command_line" } }]);
    },
  );

  it("starts the quick-rename file", () => {
    const plan = planRename([], "CommandLine", "CommandLine", "command_line", { rule: WIN_PROC });
    if (plan.kind !== "create") throw new Error(plan.kind);
    expect(plan.name).toBe(RENAME_FILE);
    expect(plan.key).toBe("CommandLine");
  });
});

describe("planRename: an existing rename is only reused where it applies", () => {
  // [description, pipeline, expected kind]
  const CASES: [string, string, RenamePlan["kind"]][] = [
    ["unconditioned mapping", pipeline(mappingStep("CommandLine: cmd")), "existing"],
    [
      "same logsource",
      pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: logsource, product: windows, category: process_creation}]\n")),
      "existing",
    ],
    ["broader logsource", pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: logsource, product: windows}]\n")), "existing"],
    ["other product", pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: logsource, product: linux}]\n")), "create"],
    ["other category", pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: logsource, category: network_connection}]\n")), "create"],
    [
      "negated logsource",
      pipeline(mappingStep("CommandLine: cmd", "    rule_cond_not: true\n    rule_conditions: [{type: logsource, product: windows}]\n")),
      "create",
    ],
    [
      "for another rule id",
      pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: rule_attribute, attribute: id, value: other}]\n")),
      "create",
    ],
    ["only for a tag the rule lacks", pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: tag, tag: attack.t1003}]\n")), "create"],
    ["only for correlation rules", pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: is_sigma_correlation_rule}]\n")), "create"],
    ["depends on pipeline state", pipeline(mappingStep("CommandLine: cmd", "    rule_conditions: [{type: processing_state, key: k, val: v}]\n")), "create"],
    ["field excluded", pipeline(mappingStep("CommandLine: cmd", "    field_name_conditions: [{type: exclude_fields, fields: [CommandLine]}]\n")), "create"],
    ["field included", pipeline(mappingStep("CommandLine: cmd", "    field_name_conditions: [{type: include_fields, fields: [CommandLine]}]\n")), "existing"],
    ["another field", pipeline(mappingStep("Image: exe")), "create"],
    ["for other backends", "allowed_backends: [kusto]\n" + pipeline(mappingStep("CommandLine: cmd")), "create"],
    ["for this backend", "allowed_backends: [splunk]\n" + pipeline(mappingStep("CommandLine: cmd")), "existing"],
    [
      "one of several steps applies",
      pipeline(
        mappingStep("CommandLine: a", "    rule_conditions: [{type: logsource, product: linux}]\n"),
        mappingStep("CommandLine: b", "    rule_conditions: [{type: logsource, product: windows}]\n"),
      ),
      "existing",
    ],
  ];

  it.each(CASES)("%s → %s", (_name, content, kind) => {
    const plan = planRename([file("a", "mine", content)], "CommandLine", "CommandLine", "command_line", { rule: WIN_PROC, siem: "splunk" });
    expect(plan.kind).toBe(kind);
    if (kind === "existing") expect(plan).toMatchObject({ fileId: "a", key: "CommandLine" });
    // Never edits a pipeline's mapping that doesn't apply to the rule
    if (kind !== "existing") expect(plan.kind === "update" ? plan.fileId : "new").toBe("new");
  });

  it.each([
    ["the rule name", "CommandLine", "process.command_line", "CommandLine"],
    ["the output name", "process.command_line", "CommandLine", "process.command_line"],
  ])("finds the entry by %s", (_n, mapped, other, key) => {
    const content = pipeline(mappingStep(`${mapped}: x`));
    const plan = planRename([file("a", "mine", content)], "CommandLine", other === "CommandLine" ? "process.command_line" : other, "y", { rule: WIN_PROC });
    expect(plan).toMatchObject({ kind: "existing", key });
  });
});

describe("planRename: joining a step with the same scope", () => {
  const renames = (body: string) => file("r", RENAME_FILE, `name: Field renames\n# keep me\npriority: 100\ntransformations:\n${body}`);
  const winStep = mappingStep(
    "Image: exe",
    "    id: rename_windows_process_creation\n    rule_conditions:\n      - type: logsource\n        product: windows\n        category: process_creation\n",
  );

  it("adds to the step for the same logsource, keeping comments", () => {
    const plan = planRename([renames(winStep)], "User", "User", "user", { rule: WIN_PROC });
    if (plan.kind !== "update") throw new Error(plan.kind);
    expect(plan.content).toContain("# keep me");
    const steps = stepsOf(plan.content);
    expect(steps).toHaveLength(1);
    expect(steps[0].mapping).toEqual({ Image: "exe", User: "user" });
  });

  it.each([
    ["another product", LINUX_PROC, "rename_linux_process_creation"],
    ["another category", WIN_NET, "rename_windows_network_connection"],
    ["a service", WIN_SEC, "rename_windows_security"],
    ["no logsource", NO_LOGSOURCE, "rename"],
  ])("adds a new step for %s, leaving the other alone", (_n, r, id) => {
    const plan = planRename([renames(winStep)], "User", "User", "user", { rule: r });
    if (plan.kind !== "update") throw new Error(plan.kind);
    const steps = stepsOf(plan.content);
    expect(steps.map((s) => s.id)).toEqual(["rename_windows_process_creation", id]);
    expect(steps[0].mapping).toEqual({ Image: "exe" });
    expect(steps[1].mapping).toEqual({ User: "user" });
    expect(validatePipeline(plan.content)).toEqual([]);
  });

  it.each([
    ["a narrower condition", "    rule_conditions: [{type: logsource, product: windows, category: process_creation, service: sysmon}]\n"],
    ["a broader condition", "    rule_conditions: [{type: logsource, product: windows}]\n"],
    ["an extra condition", "    rule_conditions: [{type: logsource, product: windows, category: process_creation}, {type: tag, tag: x}]\n"],
    ["a negated condition", "    rule_cond_not: true\n    rule_conditions: [{type: logsource, product: linux}]\n"],
    [
      "field conditions",
      "    rule_conditions: [{type: logsource, product: windows, category: process_creation}]\n    field_name_conditions: [{type: include_fields, fields: [Image]}]\n",
    ],
  ])("doesn't join a step with %s", (_n, extra) => {
    const plan = planRename([renames(mappingStep("Image: exe", extra))], "User", "User", "user", { rule: WIN_PROC });
    if (plan.kind !== "update") throw new Error(plan.kind);
    const steps = stepsOf(plan.content);
    expect(steps).toHaveLength(2);
    expect(steps[0].mapping).toEqual({ Image: "exe" });
  });

  it("joins a same-scope step in another pipeline, the quick-rename file first", () => {
    const mine = file("m", "mine", pipeline(winStep));
    expect(planRename([mine], "User", "User", "user", { rule: WIN_PROC })).toMatchObject({ kind: "update", fileId: "m" });
    expect(planRename([mine, renames(winStep)], "User", "User", "user", { rule: WIN_PROC })).toMatchObject({ kind: "update", fileId: "r" });
  });

  it("gives new steps unique ids", () => {
    const body = mappingStep("Image: exe", "    id: rename_linux_process_creation\n    rule_conditions: [{type: tag, tag: x}]\n");
    const plan = planRename([renames(body)], "User", "User", "user", { rule: LINUX_PROC });
    expect(stepsOf(contentOf(plan)).map((s) => s.id)).toEqual(["rename_linux_process_creation", "rename_linux_process_creation_2"]);
  });

  it.each([
    ["is for other backends", "allowed_backends: [kusto]\nname: x\ntransformations: []\n"],
    ["doesn't parse", "name: [oops\n"],
    ["has no transformations list", "name: x\n"],
  ])("starts a new file when the quick-rename file %s", (_n, content) => {
    const plan = planRename([file("r", RENAME_FILE, content)], "User", "User", "user", { rule: WIN_PROC, siem: "splunk" });
    expect(plan).toMatchObject({ kind: "create", name: `${RENAME_FILE}_2` });
  });

  it("maps both names through one anchored value when a pipeline renamed the field", () => {
    const plan = planRename([], "CommandLine", "process.command_line", "cmd", { rule: WIN_PROC });
    expect(stepsOf(contentOf(plan))[0].mapping).toEqual({ CommandLine: "cmd", "process.command_line": "cmd" });
    expect(contentOf(plan)).toMatch(/CommandLine: &\S+ cmd\n.*process\.command_line: \*/);
  });

  it("ignores pipelines without a field mapping", () => {
    const other = file("c", "stats", "name: s\npostprocessing:\n  - type: simple_template\n    template: '{query}'\n");
    expect(planRename([other], "Image", "Image", "exe", { rule: WIN_PROC }).kind).toBe("create");
  });
});

describe("parseRule", () => {
  it.each([
    ["title: a\nlogsource:\n  product: windows\n", { title: "a", logsource: { product: "windows" } }],
    ["title: a\n---\ntitle: b\n", { title: "a" }],
    ["- a\n- b\n", {}],
    ["just text", {}],
    ["", {}],
    ["title: [unclosed", {}],
  ])("%j", (content, expected) => expect(parseRule(content)).toMatchObject(expected));
});

describe("suggestName", () => {
  it.each([
    ["CommandLine", "command_line"],
    ["process.command_line", "command_line"],
    ["image", "image_renamed"],
    ["@Image", "image"],
    ["EventID", "event_id"],
    ["TargetFilename", "target_filename"],
    ["ParentProcessGUID", "parent_process_guid"],
    ["src_ip", "src_ip_renamed"],
    ["winlog.event_data.User", "user"],
  ])("%s → %s", (field, name) => expect(suggestName(field)).toBe(name));
});

describe("valueRange", () => {
  const text = "a: 1\nfilter:\n  selection:\n    - CommandLine: CHANGE_ME\n    - 'EventID': \"4689\"\nmap:\n  Image: &x exe\n";
  const pick = (key: string) => {
    const r = valueRange(text, key);
    return r && text.slice(...r);
  };
  it("selects plain, quoted and anchored values", () => {
    expect(pick("CommandLine")).toBe("CHANGE_ME");
    expect(pick("EventID")).toBe("4689");
    expect(pick("Image")).toBe("exe");
    expect(pick("Missing")).toBeNull();
  });
});
