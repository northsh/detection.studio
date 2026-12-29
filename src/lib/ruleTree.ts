/** The rule browser's tree: rules in groups, groups in groups, and only the open ones as rows */
import { readsOneOf } from "@/lib/insights/logsIn";
import { logName, sentenceCase } from "@/lib/labs";
import { LEVELS } from "@/lib/ruleLevels";
import { publisher, purpose } from "@/lib/ruleSources";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";

export type GroupBy = "logsource" | "tactic" | "level" | "changed";
export type SortBy = "title" | "level" | "changed";
export type RuleIcon = { kind: "product" | "log" | "tactic" | "level" | "date"; name: string };

export interface RuleGroup {
  /** Unique in the tree, and the same between visits */
  key: string;
  label: string;
  icon: RuleIcon;
  /** Rules in the group and everything below it */
  count: number;
  groups: RuleGroup[];
  rules: SigmaRule[];
}
export type TreeRow = { key: string; depth: number } & ({ group: RuleGroup; open: boolean } | { rule: SigmaRule });

/** ATT&CK's tactics in the order of an intrusion */
export const TACTICS = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "stealth",
  "defense-evasion",
  "defense-impairment",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];
export const tacticsOf = (rule: SigmaRule) => (rule.tags ?? []).flatMap((t) => (t.startsWith("attack.") && TACTICS.includes(t.slice(7)) ? [t.slice(7)] : []));

const PRODUCTS: Record<string, string> = {
  aws: "AWS",
  gcp: "Google Cloud",
  macos: "macOS",
  m365: "Microsoft 365",
  github: "GitHub",
  gitlab: "GitLab",
  opencanary: "OpenCanary",
  rpc_firewall: "RPC Firewall",
  jvm: "Java",
  nodejs: "Node.js",
  sql: "SQL",
  onelogin: "OneLogin",
  fortigate: "FortiGate",
  "1password": "1Password",
  "": "Any product",
};
export const productName = (product = "") => PRODUCTS[product] ?? sentenceCase(product);
const LOGS: Record<string, string> = {
  dns: "DNS",
  dns_query: "DNS query",
  "dns-client": "DNS client",
  "dns-server": "DNS server",
  cloudtrail: "CloudTrail",
  "gcp.audit": "Audit",
  aaa: "AAA",
  bgp: "BGP",
  wmi: "WMI",
  wmi_event: "WMI event",
  windefend: "Defender",
  ntlm: "NTLM",
  http: "HTTP",
  pim: "Privileged identities",
  riskdetection: "Risk detection",
  signinlogs: "Sign-in logs",
  auditlogs: "Audit logs",
  activitylogs: "Activity logs",
};
const sourceOf = (rule: SigmaRule) => rule.logsource?.category || rule.logsource?.service || "";
export const sourceName = (rule: SigmaRule) => (sourceOf(rule) ? (LOGS[sourceOf(rule)] ?? logName(sourceOf(rule).replace(/\./g, " "))) : "Other");

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

type Level = (rule: SigmaRule) => { id: string; label: string; icon: RuleIcon; order?: number }[];
const byProduct: Level = (r) => {
  const id = r.logsource?.product ?? "";
  return [{ id, label: productName(id), icon: { kind: "product", name: id } }];
};
const bySource: Level = (r) => [{ id: sourceOf(r), label: sourceName(r), icon: { kind: "log", name: sourceOf(r) } }];
const tactic = (id: string) => ({
  id,
  label: id ? sentenceCase(id) : "No tactic",
  icon: { kind: "tactic", name: id } as const,
  order: id ? TACTICS.indexOf(id) : 99,
});
const byTactic: Level = (r) => (tacticsOf(r).length ? [...new Set(tacticsOf(r))].map(tactic) : [tactic("")]);
/** Under a log source a rule is listed once, by the first tactic it names */
const byFirstTactic: Level = (r) => [tactic(tacticsOf(r)[0] ?? "")];
const byLevel: Level = (r) => {
  const id = (r.level || "").toLowerCase();
  return [{ id, label: id ? sentenceCase(id) : "No level", icon: { kind: "level", name: id }, order: -LEVELS.indexOf(id) }];
};
const byYear: Level = (r) => {
  const id = (r.modified || "").slice(0, 4);
  return [{ id, label: id || "No date", icon: { kind: "date", name: id }, order: -Number(id) }];
};
const byMonth: Level = (r) => {
  const month = Number((r.modified || "").slice(5, 7));
  return [{ id: String(month), label: MONTHS[month - 1] ?? "No date", icon: { kind: "date", name: "" }, order: -month }];
};

/** Each way to group, from the outside in. A step is taken where more rules than `over` would sit in one list */
const STEPS: Record<GroupBy, { by: Level; over: number }[]> = {
  logsource: [
    { by: byProduct, over: 0 },
    { by: bySource, over: 12 },
    { by: byFirstTactic, over: 150 },
  ],
  tactic: [
    { by: byTactic, over: 0 },
    { by: byProduct, over: 12 },
    { by: bySource, over: 60 },
  ],
  level: [
    { by: byLevel, over: 0 },
    { by: byProduct, over: 12 },
    { by: bySource, over: 60 },
  ],
  changed: [
    { by: byYear, over: 0 },
    { by: byMonth, over: 12 },
  ],
};

const title = (a: SigmaRule, b: SigmaRule) => a.title.localeCompare(b.title, "en");
const SORTS: Record<SortBy, (a: SigmaRule, b: SigmaRule) => number> = {
  title,
  level: (a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || title(a, b),
  changed: (a, b) => (b.modified || "").localeCompare(a.modified || "") || title(a, b),
};
export const sortRules = (rules: SigmaRule[], by: SortBy) => [...rules].sort(SORTS[by]);

export function buildTree(rules: SigmaRule[], groupBy: GroupBy, sortBy: SortBy): RuleGroup[] {
  const split = (list: SigmaRule[], step: number, parent: string): RuleGroup[] => {
    const { by } = STEPS[groupBy][step];
    const found = new Map<string, RuleGroup & { order: number }>();
    for (const rule of list) {
      for (const { id, label, icon, order = 0 } of by(rule)) {
        let group = found.get(id);
        if (!group) found.set(id, (group = { key: `${parent}/${id}`, label, icon, count: 0, groups: [], rules: [], order }));
        group.rules.push(rule);
        group.count++;
      }
    }
    const next = STEPS[groupBy][step + 1];
    return [...found.values()]
      .sort((a, b) => a.order - b.order || b.count - a.count || a.label.localeCompare(b.label, "en"))
      .map(({ order: _, ...group }) => {
        const inner = next && group.count > next.over ? split(group.rules, step + 1, group.key) : [];
        // A group with one group in it is a click for nothing
        return inner.length > 1 ? { ...group, groups: inner, rules: [] } : { ...group, rules: sortRules(group.rules, sortBy) };
      });
  };
  return split(rules, 0, groupBy);
}

export function treeRows(groups: RuleGroup[], open: ReadonlySet<string>, depth = 0): TreeRow[] {
  return groups.flatMap((group): TreeRow[] => {
    const isOpen = open.has(group.key);
    const row: TreeRow = { key: group.key, depth, group, open: isOpen };
    if (!isOpen) return [row];
    return [row, ...treeRows(group.groups, open, depth + 1), ...group.rules.map((rule) => ({ key: `${group.key}:${rule.path}`, depth: depth + 1, rule }))];
  });
}

/** The groups to open so that a rule can be seen, or none when it is not in the tree */
export function pathTo(groups: RuleGroup[], rule: SigmaRule): string[] {
  for (const group of groups) {
    if (group.rules.some((r) => r.path === rule.path)) return [group.key];
    const inner = pathTo(group.groups, rule);
    if (inner.length) return [group.key, ...inner];
  }
  return [];
}
export const allKeys = (groups: RuleGroup[]): string[] => groups.flatMap((g) => [g.key, ...allKeys(g.groups)]);

// ── Filters ─────────────────────────────────────────────────────
export interface RuleFilters {
  source: string[];
  purpose: string[];
  level: string[];
  status: string[];
  /** Only rules with events to test them on */
  tested: boolean;
  /** Only rules that an attack recorded in Labs set off */
  recorded: boolean;
  /** Only rules that read one of these logs, such as "windows/process_creation" */
  log: string[];
}
export const noFilters = (): RuleFilters => ({ source: [], purpose: [], level: [], status: [], tested: false, recorded: false, log: [] });

const passes = (rule: SigmaRule, f: RuleFilters) =>
  (!f.source.length || f.source.includes(publisher(rule))) &&
  (!f.purpose.length || f.purpose.includes(purpose(rule))) &&
  (!f.level.length || f.level.includes(rule.level)) &&
  (!f.status.length || f.status.includes(rule.status)) &&
  (!f.tested || !!rule.regression_tests_path) &&
  (!f.recorded || !!rule.labs?.length) &&
  (!f.log.length || readsOneOf(rule.logsource ?? {}, f.log));
export const filterRules = (rules: SigmaRule[], f: RuleFilters) => rules.filter((r) => passes(r, f));

/** How many rules each choice would show, with the other filters as they are */
export function facetCounts(rules: SigmaRule[], f: RuleFilters) {
  const count = (list: SigmaRule[], of: (r: SigmaRule) => string) => {
    const counts: Record<string, number> = {};
    for (const r of list) counts[of(r)] = (counts[of(r)] ?? 0) + 1;
    return counts;
  };
  return {
    source: count(filterRules(rules, { ...f, source: [] }), publisher),
    purpose: count(filterRules(rules, { ...f, purpose: [] }), purpose),
    level: count(filterRules(rules, { ...f, level: [] }), (r) => r.level),
    status: count(filterRules(rules, { ...f, status: [] }), (r) => r.status),
    tested: filterRules(rules, { ...f, tested: true }).length,
    recorded: filterRules(rules, { ...f, recorded: true }).length,
  };
}
