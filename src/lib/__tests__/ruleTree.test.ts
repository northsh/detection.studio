import { describe, expect, it } from "bun:test";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";
import { allKeys, buildTree, facetCounts, filterRules, noFilters, pathTo, sourceName, treeRows } from "../ruleTree";

const rule = (n: number, over: Partial<SigmaRule> = {}) =>
  ({
    path: `rules/${n}.yml`,
    title: `Rule ${String(n).padStart(3, "0")}`,
    level: "medium",
    status: "test",
    modified: "2025-03-01",
    tags: [],
    logsource: {},
    ...over,
  }) as SigmaRule;
const windows = (n: number, category: string, over: Partial<SigmaRule> = {}) => rule(n, { logsource: { product: "windows", category }, ...over });

const rules = [
  ...Array.from({ length: 10 }, (_, i) => windows(i, "process_creation", { level: i ? "low" : "critical", modified: `2024-0${(i % 9) + 1}-01` })),
  ...Array.from({ length: 5 }, (_, i) => windows(20 + i, "registry_set")),
  rule(40, { logsource: { product: "linux", service: "auditd" }, tags: ["attack.persistence", "attack.t1053", "attack.execution"], labs: ["T1053-1"] }),
  rule(41, { logsource: { category: "proxy" }, regression_tests_path: "x" }),
];
const shape = (groups: ReturnType<typeof buildTree>): unknown => groups.map((g) => [g.label, g.count, ...(g.groups.length ? [shape(g.groups)] : [])]);

describe("filtering by publisher", () => {
  const mixed = [rule(1), rule(2, { source: "labs" }), rule(3, { source: "labs", level: "high" })];

  it("tells Labs' rules from SigmaHQ's", () => {
    expect(filterRules(mixed, { ...noFilters(), source: ["Labs"] })).toEqual(mixed.slice(1));
    expect(filterRules(mixed, { ...noFilters(), source: ["SigmaHQ"] })).toEqual(mixed.slice(0, 1));
  });
  it("tells hunting rules from detections", () => {
    const hunt = rule(4, { path: "rules-threat-hunting/a.yml" });
    expect(filterRules([...mixed, hunt], { ...noFilters(), purpose: ["Threat hunting"] })).toEqual([hunt]);
  });
  it("counts each publisher under the other filters", () => {
    expect(facetCounts(mixed, { ...noFilters(), source: ["Labs"], level: ["medium"] }).source).toEqual({ SigmaHQ: 1, Labs: 1 });
  });
});

describe("buildTree", () => {
  it("splits a large product by log source and leaves a small one whole, the largest first", () => {
    expect(shape(buildTree(rules, "logsource", "title"))).toEqual([
      [
        "Windows",
        15,
        [
          ["Process creation", 10],
          ["Registry set", 5],
        ],
      ],
      ["Any product", 1],
      ["Linux", 1],
    ]);
  });

  it("does not nest a group that would hold all of its parent", () => {
    const one = Array.from({ length: 20 }, (_, i) => windows(i, "process_creation"));
    expect(shape(buildTree(one, "logsource", "title"))).toEqual([["Windows", 20]]);
  });

  it("splits a very large log source by the first tactic of each rule", () => {
    const many = Array.from({ length: 160 }, (_, i) =>
      windows(i, "process_creation", { tags: i % 2 ? ["attack.impact", "attack.execution"] : ["attack.execution"] }),
    );
    const [group] = buildTree([...many, windows(900, "registry_set")], "logsource", "title");
    expect(shape(group.groups)).toEqual([
      [
        "Process creation",
        160,
        [
          ["Execution", 80],
          ["Impact", 80],
        ],
      ],
      ["Registry set", 1],
    ]);
  });

  it("lists a rule under each of its tactics, in the order of an intrusion", () => {
    expect(shape(buildTree(rules.slice(-2), "tactic", "title"))).toEqual([
      ["Execution", 1],
      ["Persistence", 1],
      ["No tactic", 1],
    ]);
  });

  it("puts the worst severity and the latest change first", () => {
    expect(buildTree(rules, "level", "title").map((g) => g.label)).toEqual(["Critical", "Medium", "Low"]);
    expect(buildTree(rules, "changed", "title").map((g) => g.label)).toEqual(["2025", "2024"]);
  });

  it("sorts the rules of a group", () => {
    const first = (by: "title" | "level" | "changed") => buildTree(rules.slice(0, 10), "logsource", by)[0].rules[0].title;
    expect([first("title"), first("level"), first("changed")]).toEqual(["Rule 000", "Rule 000", "Rule 008"]);
  });
});

describe("rows", () => {
  const tree = buildTree(rules, "logsource", "title");
  it("shows closed groups alone, and an open one with what it holds", () => {
    expect(treeRows(tree, new Set())).toHaveLength(3);
    const rows = treeRows(tree, new Set(["logsource/windows", "logsource/windows/registry_set"]));
    expect(rows.map((r) => ("rule" in r ? r.rule.title : r.group.label)).slice(0, 4)).toEqual(["Windows", "Process creation", "Registry set", "Rule 020"]);
    expect(rows.map((r) => r.depth).slice(0, 4)).toEqual([0, 1, 1, 2]);
    expect(new Set(rows.map((r) => r.key)).size).toBe(rows.length);
  });
  it("finds the groups that hold a rule", () => {
    expect(pathTo(tree, rules[12])).toEqual(["logsource/windows", "logsource/windows/registry_set"]);
    expect(pathTo(tree, rule(999))).toEqual([]);
    expect(allKeys(tree)).toHaveLength(5);
  });
  it("names log sources in words", () => {
    expect([windows(1, "ps_script"), rule(1, { logsource: { service: "cloudtrail" } }), rule(1)].map(sourceName)).toEqual([
      "PowerShell script",
      "CloudTrail",
      "Other",
    ]);
  });
});

describe("filters", () => {
  it("combines the choices, and counts each one with the others applied", () => {
    const f = { ...noFilters(), level: ["low", "critical"] };
    expect(filterRules(rules, f)).toHaveLength(10);
    expect(filterRules(rules, { ...noFilters(), recorded: true }).map((r) => r.title)).toEqual(["Rule 040"]);
    const counts = facetCounts(rules, f);
    expect(counts.level).toEqual({ critical: 1, low: 9, medium: 7 });
    expect(counts.status).toEqual({ test: 10 });
    expect([counts.tested, counts.recorded]).toEqual([0, 0]);
  });
});
