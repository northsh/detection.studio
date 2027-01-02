/**
 * Figures about Labs on the docs pages, worked out from public/labs when the site is built, so a page
 * is right after every import. In a page's text, `{labs:tests}` becomes a number. On a line of its own,
 * `<LabsTable name="systems" />` becomes a table. Components get the rest from `virtual:labs-figures`.
 * An unknown name stops the build.
 */
import { readdirSync, readFileSync } from "node:fs";

/** The parts of public/labs read here. src/lib/labs.ts has all of them */
interface LabsIndex {
  tests: { platform: string; tactics: string[]; on: string[]; seconds?: number }[];
}
interface LabsSetups {
  systems: Record<string, { platform: string; name: string }>;
}
interface LabsTechnique {
  tests: Record<
    string,
    {
      platform: string;
      rules: { id: string; caused?: boolean; on?: string }[];
      runs?: { system: string; logging: string; events: number; log?: { events: number } }[];
    }
  >;
  rules: Record<string, { log: string }>;
}

export type FigurePlatform = "windows" | "linux" | "macos";
const PLATFORMS: FigurePlatform[] = ["windows", "linux", "macos"];
const NAMES: Record<FigurePlatform, string> = { windows: "Windows", linux: "Linux", macos: "macOS" };

/** Logs in a figure before the rest go together as "Other logs" */
const LOGS_SHOWN = 6;

export interface LogOrder {
  /** Sigma's name for the log, the ones that add most first. The last can be "other" */
  logs: string[];
  /** Tests by the logs their rules read: a bit per log in `logs`, and how many tests have that set */
  sets: [mask: number, tests: number][];
}

export interface SetupVolume {
  id: string;
  name: string;
  /** Events logged during a test, in the middle of the tests */
  median: number;
}

export interface LabsFigures {
  counts: Record<string, number>;
  order: Record<FigurePlatform, LogOrder>;
  tactics: { id: string; tests: Record<FigurePlatform, number> }[];
  /** For each Windows system: the tests that ran with every one of these setups */
  volumes: { system: string; name: string; tests: number; setups: SetupVolume[] }[];
  systems: { name: string; platform: FigurePlatform; tests: number; runs: number; setups: string[] }[];
}

const labsDir = new URL("../../public/labs/", import.meta.url);
const read = <T>(file: string): T => JSON.parse(readFileSync(new URL(file, labsDir), "utf8")) as T;

/** Puts the log first that adds the most tests, then the one that adds the most to it, and so on */
export function greedyOrder(tests: Set<string>[]): string[] {
  const order: string[] = [];
  let left = tests.filter((logs) => logs.size);
  while (left.length) {
    const adds = new Map<string, number>();
    for (const logs of left) for (const log of logs) adds.set(log, (adds.get(log) ?? 0) + 1);
    const [best] = [...adds].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
    order.push(best);
    left = left.filter((logs) => !logs.has(best));
  }
  return order;
}

export function logOrder(tests: Set<string>[], shown = LOGS_SHOWN): LogOrder {
  const all = greedyOrder(tests);
  const logs = all.length > shown + 1 ? [...all.slice(0, shown), "other"] : all;
  const sets = new Map<number, number>();
  for (const own of tests) {
    let mask = 0;
    for (const log of own) {
      const at = logs.indexOf(log);
      if (at >= 0) mask |= 1 << at;
      else if (logs.at(-1) === "other") mask |= 1 << (logs.length - 1);
    }
    if (mask) sets.set(mask, (sets.get(mask) ?? 0) + 1);
  }
  return { logs, sets: [...sets].sort((a, b) => a[0] - b[0]) };
}

const median = (values: number[]) => {
  const sorted = [...values].sort((a, b) => a - b);
  const half = sorted.length >> 1;
  return sorted.length % 2 ? sorted[half] : (sorted[half - 1] + sorted[half]) / 2;
};

/** Setups that every Windows system was recorded with, the least logging first */
const COMPARED = ["stock", "audit", "sysmon-swift", "sysmon-modular", "sysmon-full"];
const SETUP_NAMES: Record<string, string> = {
  stock: "As installed",
  audit: "Audit policy and PowerShell",
  "sysmon-swift": "With SwiftOnSecurity's Sysmon",
  "sysmon-modular": "With sysmon-modular",
  "sysmon-full": "With nearly all of Sysmon",
};

let made: LabsFigures | undefined;

export function labsFigures(): LabsFigures {
  if (made) return made;
  const index = read<LabsIndex>("index.json");
  const setups = read<LabsSetups>("setups.json");
  // As the Labs list: a test counts for each platform it ran on
  const ranOn = (t: LabsIndex["tests"][number], platform: FigurePlatform) =>
    t.platform === platform || t.on.some((s) => setups.systems[s]?.platform === platform);
  const counts: Record<string, number> = { tests: index.tests.length, techniques: 0, runs: 0, logs: 0, events: 0, films: 0 };
  const matched: Record<FigurePlatform, Set<string>[]> = { windows: [], linux: [], macos: [] };
  const rules = new Set<string>();
  const perSystem = new Map<string, { tests: Set<string>; runs: number; setups: Set<string> }>();
  const perSetup = new Map<string, Map<string, number>[]>();

  for (const file of readdirSync(new URL("techniques/", labsDir)).filter((f) => f.endsWith(".json"))) {
    const technique = read<LabsTechnique>(`techniques/${file}`);
    counts.techniques++;
    for (const [id, test] of Object.entries(technique.tests)) {
      const logs = new Map<string, Set<string>>();
      for (const hit of test.rules) {
        if (!hit.caused) continue;
        rules.add(hit.id);
        const on = hit.on ?? test.platform;
        logs.set(on, (logs.get(on) ?? new Set()).add(technique.rules[hit.id].log));
      }
      for (const [on, names] of logs) matched[on as FigurePlatform]?.push(names);

      const byVolume = new Map<string, Map<string, number>>();
      for (const run of test.runs ?? []) {
        counts.runs++;
        counts.events += run.log?.events ?? 0;
        if (run.log) counts.logs++;
        const system = perSystem.get(run.system) ?? { tests: new Set(), runs: 0, setups: new Set() };
        system.tests.add(id);
        system.runs++;
        system.setups.add(run.logging);
        perSystem.set(run.system, system);
        byVolume.set(run.system, (byVolume.get(run.system) ?? new Map()).set(run.logging, run.events));
      }
      for (const [system, events] of byVolume) {
        if (COMPARED.every((setup) => events.has(setup))) perSetup.set(system, [...(perSetup.get(system) ?? []), events]);
      }
    }
  }
  counts.rules = rules.size;
  counts.films = index.tests.filter((t) => t.seconds).length;
  counts.systems = perSystem.size;
  for (const platform of PLATFORMS) {
    counts[platform] = index.tests.filter((t) => ranOn(t, platform)).length;
    counts[`${platform}-matched`] = matched[platform].length;
  }

  const tactics = new Map<string, Record<FigurePlatform, number>>();
  for (const test of index.tests) {
    for (const tactic of test.tactics) {
      const row = tactics.get(tactic) ?? { windows: 0, linux: 0, macos: 0 };
      for (const platform of PLATFORMS) if (ranOn(test, platform)) row[platform]++;
      tactics.set(tactic, row);
    }
  }

  made = {
    counts,
    order: { windows: logOrder(matched.windows), linux: logOrder(matched.linux), macos: logOrder(matched.macos) },
    tactics: [...tactics].map(([id, tests]) => ({ id, tests })).sort((a, b) => b.tests.windows - a.tests.windows),
    volumes: [...perSetup]
      .filter(([, tests]) => tests.length >= 100)
      .map(([system, tests]) => ({
        system,
        name: setups.systems[system].name,
        tests: tests.length,
        setups: COMPARED.map((id) => ({ id, name: SETUP_NAMES[id], median: median(tests.map((t) => t.get(id)!)) })),
      })),
    systems: [...perSystem]
      .map(([id, s]) => ({
        name: setups.systems[id]?.name ?? id,
        platform: setups.systems[id]?.platform as FigurePlatform,
        tests: s.tests.size,
        runs: s.runs,
        setups: [...s.setups].sort(),
      }))
      .sort((a, b) => PLATFORMS.indexOf(a.platform) - PLATFORMS.indexOf(b.platform) || b.tests - a.tests),
  };
  return made;
}

const number = (n: number) => n.toLocaleString("en-GB");

const TABLES: Record<string, () => string[][]> = {
  systems: () => [
    ["System", "Tests", "Runs", "Logging setups"],
    ...labsFigures().systems.map((s) => [s.name, number(s.tests), number(s.runs), String(s.setups.length)]),
  ],
  platforms: () => [
    ["Platform", "Tests", "Log that matches the most"],
    ...PLATFORMS.map((p) => [NAMES[p], number(labsFigures().counts[p]), `\`${labsFigures().order[p].logs[0]}\``]),
  ],
};

const TABLE = /^<LabsTable name="([^"]*)" \/>$/gm;
const TOKEN = /\{labs:([a-z-]+)\}/g;

/** The page's markdown with Labs' figures filled in */
export function expandLabsFigures(markdown: string): string {
  return markdown
    .replace(TABLE, (_, name: string) => {
      if (!TABLES[name]) throw new Error(`There is no <LabsTable name="${name}">: see TABLES in src/docs/labsFigures.ts`);
      const [head, ...rows] = TABLES[name]();
      return [head, head.map(() => "---"), ...rows].map((cells) => `| ${cells.join(" | ")} |`).join("\n");
    })
    .replace(TOKEN, (_, name: string) => {
      const value = labsFigures().counts[name];
      if (value === undefined) throw new Error(`There is no figure {labs:${name}}: see src/docs/labsFigures.ts`);
      return number(value);
    });
}
