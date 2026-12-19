import { describe, expect, it } from "bun:test";
import { ref } from "vue";
import { useRuleFiltering } from "../useRuleFiltering";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";

const r = (id: string, over: Partial<SigmaRule> = {}): SigmaRule => ({
  id,
  title: `Rule ${id}`,
  description: "",
  status: "stable",
  author: "someone",
  date: "",
  modified: "",
  tags: [],
  level: "high",
  path: `rules/${id}.yml`,
  ...over,
});

const rules = [
  r("ps", { title: "Suspicious PowerShell", tags: ["attack.execution"], logsource: { product: "windows", category: "process_creation" } }),
  r("ssh", { title: "SSH brute force", author: "Alice", status: "test", logsource: { product: "linux", service: "sshd" } }),
  r("old", { title: "Old rule", status: "deprecated", logsource: { product: "windows" } }),
  r("exp", { title: "New idea", description: "Detects mimikatz", status: "experimental", logsource: { product: "aws", service: "cloudtrail" } }),
  r("nostatus", { title: "No status", status: "" }),
];

const titles = (f: ReturnType<typeof useRuleFiltering>) => f.filteredRules.value.map((x) => x.id);

describe("useRuleFiltering text search", () => {
  it.each([
    ["", ["ps", "ssh", "exp"]],
    ["powershell", ["ps"]],
    ["POWERSHELL", ["ps"]],
    ["  powershell  ", ["ps"]],
    ["alice", ["ssh"]],
    ["mimikatz", ["exp"]],
    ["attack.exec", ["ps"]],
    ["nothing-matches", []],
    ["   ", ["ps", "ssh", "exp"]],
  ])("query %j", (query, expected) => {
    const f = useRuleFiltering(ref(rules));
    f.updateSearchQuery(query);
    expect(titles(f)).toEqual(expected);
  });
});

describe("useRuleFiltering status filters", () => {
  it.each([
    [[], ["ps", "ssh", "exp"]],
    [["deprecated"], ["ps", "ssh", "old", "exp"]],
    [["stable"], ["ssh", "exp"]],
    // no status selected: no status filtering at all
    [
      ["stable", "test", "experimental"],
      ["ps", "ssh", "old", "exp", "nostatus"],
    ],
  ])("toggling %j", (toggles, expected) => {
    const f = useRuleFiltering(ref(rules));
    for (const t of toggles) f.toggleStatusFilter(t);
    expect(titles(f)).toEqual(expected);
  });
});

describe("useRuleFiltering product filter", () => {
  it.each([
    ["windows", ["ps"]],
    ["process_creation", ["ps"]],
    ["sshd", ["ssh"]],
    ["cloudtrail", ["exp"]],
    ["macos", []],
  ])("%s", (product, expected) => {
    const f = useRuleFiltering(ref(rules));
    f.filterState.selectedProduct = product;
    expect(titles(f)).toEqual(expected);
    f.clearFilters();
    expect(titles(f)).toEqual(["ps", "ssh", "exp"]);
  });

  it("offers every product, category and service once, sorted", () => {
    const f = useRuleFiltering(ref(rules));
    expect(f.productOptions.value).toEqual(["aws", "cloudtrail", "linux", "process_creation", "sshd", "windows"]);
  });

  it.each([
    ["", 6],
    ["WIN", 1],
    ["s", 4],
  ])("product search %j", (q, n) => {
    const f = useRuleFiltering(ref(rules));
    f.productSearchQuery.value = q;
    expect(f.filteredProductOptions.value).toHaveLength(n);
  });
});
