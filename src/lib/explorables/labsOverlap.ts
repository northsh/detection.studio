/** How Labs' rules and SigmaHQ's overlap. The counts come from scripts/labs-overlap.py. */
import data from "@/docs/labs-overlap.json";
import type { SankeyLink, SankeyNode } from "./sankey";

export type Floor = "any" | "medium" | "high";
export type TestSource = "all" | "atomic" | "labs";
type Outcome = "sigmahq" | "both" | "labs" | "none";

export const FLOORS: { value: Floor; label: string }[] = [
  { value: "any", label: "Any level" },
  { value: "medium", label: "Medium and up" },
  { value: "high", label: "High and up" },
];

const add = (links: Map<string, SankeyLink>, from: string, to: string, n: number) => {
  const key = `${from}>${to}`;
  const link = links.get(key);
  if (link) link[2] += n;
  else links.set(key, [from, to, n]);
};

const TEST_NODES: SankeyNode[] = [
  { id: "all", name: "All attack tests", short: "All tests", column: 0, tone: "plain" },
  { id: "atomic", name: "Atomic Red Team", short: "Atomic", column: 1, tone: "plain" },
  { id: "labs-tests", name: "Labs' own attacks", short: "Labs' own", column: 1, tone: "plain" },
  { id: "recorded", name: "Recorded", column: 2, tone: "plain" },
  { id: "aside", name: "Set aside", column: 2, tone: "quiet" },
  { id: "missing", name: "Not recorded", short: "Not run", column: 2, tone: "quiet" },
  { id: "sigmahq", name: "Only SigmaHQ's rules", short: "Only SigmaHQ", column: 3, tone: "sigma" },
  { id: "both", name: "Both", column: 3, tone: "both" },
  { id: "labs", name: "Only Labs' rules", short: "Only Labs", column: 3, tone: "labs" },
  { id: "none", name: "Neither", column: 3, tone: "quiet" },
  { id: "waiting", name: "Result to come", column: 3, tone: "fixed" },
];

export function testFunnel(source: TestSource, floor: Floor) {
  const at = 3 + FLOORS.findIndex((f) => f.value === floor);
  const links = new Map<string, SankeyLink>();
  const found: Record<Outcome, number> = { sigmahq: 0, both: 0, labs: 0, none: 0 };
  let recorded = 0;
  let waiting = 0;
  for (const row of data.tests) {
    const n = row[6] as number;
    if (source !== "all" && row[0] !== source) continue;
    const from = row[0] === "labs" ? "labs-tests" : "atomic";
    add(links, "all", from, n);
    // Tests in open work count as recorded, without a result
    add(links, from, row[2] === "waiting" ? "recorded" : (row[2] as string), n);
    if (row[2] === "waiting") {
      waiting += n;
      add(links, "recorded", "waiting", n);
    }
    if (row[2] !== "recorded") continue;
    recorded += n;
    found[row[at] as Outcome] += n;
    add(links, "recorded", row[at] as string, n);
  }
  return { nodes: TEST_NODES, links: [...links.values()], found, recorded, waiting };
}

const PLATFORMS = ["Windows", "Linux", "macOS", "Kubernetes", "Cloud and SaaS", "Apps and network"];

export const OUTCOMES = [
  {
    id: "sigmahq-only",
    name: "Only in SigmaHQ",
    tone: "sigma",
    meaning: "Labs has no rule like it.",
    example: "SigmaHQ flags vaultcmd listing the logins saved in Windows.",
  },
  {
    id: "shared",
    name: "In both, at least partly",
    short: "In both",
    tone: "both",
    meaning: "The other set has a rule for the same behaviour, or for part of it.",
    example: "When Internet Explorer starts a program, SigmaHQ flags PowerShell. Labs flags cmd, wscript, mshta and five more.",
  },
  {
    id: "labs-only",
    name: "Only in Labs",
    tone: "labs",
    meaning: "SigmaHQ has no rule like it.",
    example: "Labs flags a command that reads the saved database logins of DBeaver.",
  },
] as const;
type OutcomeId = (typeof OUTCOMES)[number]["id"];
type Side = "sigmahq" | "labs";

const RULE_NODES: SankeyNode[] = [
  { id: "sigmahq", name: "SigmaHQ", column: 0, tone: "sigma" },
  { id: "labs", name: "Labs", column: 0, tone: "labs" },
  ...OUTCOMES.map((o) => ({ id: o.id, name: o.name, short: "short" in o ? o.short : undefined, tone: o.tone, column: 1 })),
  ...PLATFORMS.map((name) => ({ id: name, name, short: name.replace(/ and .*/, ""), column: 2, tone: "plain" as const })),
];

const empty = () => ({ total: 0, only: 0, partly: 0, same: 0 });
const place = (name: string) => ({ name, sigmahq: empty(), labs: empty() });
type Place = ReturnType<typeof place>;

/** Every rule of both sets, by whether the other set has one like it */
export function ruleSets() {
  const links = new Map<string, SankeyLink>();
  const sides = { sigmahq: empty(), labs: empty() };
  const platforms = PLATFORMS.map((name) => ({ ...place(name), products: [] as Place[] }));
  for (const [side, verdict, name, product, n] of data.sets as [Side, "same" | "part" | "new", string, string, number][]) {
    const outcome: OutcomeId = verdict === "new" ? `${side}-only` : "shared";
    add(links, side, outcome, n);
    add(links, outcome, name, n);
    const platform = platforms.find((p) => p.name === name)!;
    const counts = [sides[side], platform[side]];
    if (product !== name) {
      let row = platform.products.find((p) => p.name === product);
      if (!row) platform.products.push((row = place(product)));
      counts.push(row[side]);
    }
    for (const count of counts) {
      count.total += n;
      count[verdict === "new" ? "only" : verdict === "part" ? "partly" : "same"] += n;
    }
  }
  const size = (p: Place) => p.sigmahq.total + p.labs.total;
  for (const { products } of platforms) products.sort((a, b) => size(b) - size(a));
  return { nodes: RULE_NODES, links: [...links.values()], sides, platforms };
}

export const openWork = data.open;
export const fixedRules = (data.fixed as [string, string, number][]).reduce((t, [, , n]) => t + n, 0);

export interface TacticRow {
  id: string;
  name: string;
  sigmahq: number;
  both: number;
  labs: number;
  none: number;
}

export const tacticRows = (floor: Floor): TacticRow[] =>
  (data.tactics[floor] as [string, number, number, number, number][])
    .map(([id, sigmahq, both, labs, none]) => ({ id, name: (id.charAt(0).toUpperCase() + id.slice(1)).replaceAll("-", " "), sigmahq, both, labs, none }))
    .sort((a, b) => b.labs - a.labs);

const KINDS: Record<string, string> = {
  never_matches: "Can't match at all",
  misses_standard_form: "Misses the usual form",
  dead_part: "One part can't match",
  wrong_match: "Matches something else",
  filter_defeats: "Its own filter hides the attack",
  wrong_metadata: "Wrong title or tag",
};

export const fixKinds = Object.entries(KINDS)
  .map(([id, name]) => {
    const of = (state: string) => (data.kinds as [string, string, number][]).reduce((t, [k, s, n]) => (k === id && s === state ? t + n : t), 0);
    return { id, name, proven: of("proven"), unproven: of("unproven") };
  })
  .sort((a, b) => b.proven + b.unproven - a.proven - a.unproven);
