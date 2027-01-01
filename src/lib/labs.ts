/**
 * The Labs section: recordings of Atomic Red Team tests, with the Sigma rules each one set off.
 * scripts/import-labs.py writes the data (public/labs) from the private northsh/labs-private repository.
 */
import { LEVELS } from "@/lib/ruleLevels";
import { versioned } from "@/lib/versioned";
import type { ExampleSeed } from "@/lib/docsExamples";
import type { RunLog } from "@/lib/runLog";
import type { EventPart } from "@/lib/insights/datasets";
import type { Part } from "@/lib/insights/logSource";

export type Level = "informational" | "low" | "medium" | "high" | "critical";
export type LabsPlatform = "windows" | "linux" | "macos";
export const PLATFORM_NAMES: Record<LabsPlatform, string> = { windows: "Windows", linux: "Linux", macos: "macOS" };
export const platformName = (platform: string) => PLATFORM_NAMES[platform as LabsPlatform] ?? platform;

/** One row of the list */
export interface LabsTest {
  /** The technique and the test's number in Atomic Red Team, e.g. "T1059.003-4" */
  id: string;
  name: string;
  platform: LabsPlatform;
  system?: string;
  tactics: string[];
  /** Events logged while the test ran. Older recordings have no count */
  events?: number;
  /** Rules the test itself set off, and the highest of their levels */
  rules: number;
  level?: Level;
  /** Length of the clip. Tests without one were recorded as logs only */
  seconds?: number;
  /** The clip's file, see LabsClip */
  film?: string;
  /** Every system it was recorded on, see LabsSetups */
  on: string[];
}

export interface LabsIndex {
  /** The SigmaHQ commit the rules come from */
  sigma: string;
  atomics: string;
  techniques: Record<string, string>;
  tests: LabsTest[];
}

export interface LabsRule {
  title: string;
  level: Level;
  source: "sigmahq" | "labs";
  path: string;
  log: string;
  /** The rule itself, for Labs' own. SigmaHQ's are read from GitHub */
  yaml?: string;
}

export type LabsEvent = Record<string, unknown>;

export interface RuleHit {
  id: string;
  /** Index into the technique's events */
  event: number;
  matches: number;
  /** Times of the matching events, in seconds since 1970 */
  at: number[];
  /** Fields too long to publish whole */
  cut?: string[];
  /** Other tests that ran in the same recording, so any of them can have caused the match */
  shared?: string[];
  /** The recording also holds tests that are not published */
  own?: boolean;
  /** The test itself set the rule off. The others matched something else in the recording */
  caused?: boolean;
  /** Matched on another platform than the page's, in a recording with times of its own */
  on?: LabsPlatform;
}

export interface LabsClip {
  /** Its name in the store, without the ending */
  file: string;
  seconds: number;
  system: string;
  command: string;
  exit: number;
  /** Stretches in which nothing moves, as [from, to] */
  idle: [number, number][];
  /** Captions by hand, or the commands as they were typed. A Windows film can have none */
  moments: { at: number; text: string }[];
}

/** One run of a test: a system with one logging setup */
export interface LabsRun {
  system: string;
  logging: string;
  /** Sysmon's or auditd's, see LabsSetups */
  configuration?: string;
  exit: number;
  events: number;
  /** Labs' own rules that matched in it. SigmaHQ's are named for the whole test only */
  rules: string[];
  /** Every event of the test on this system, to download. Missing when Labs held it back */
  log?: { hash: string; events: number; bytes: number };
}

export type Sensor =
  | "audit-policy"
  | "command-lines"
  | "powershell"
  | "sysmon"
  | "more-logs"
  | "auditd"
  | "kubernetes-audit"
  | "falco"
  | "hubble"
  | "tetragon"
  | "endpoint-security";

export interface LabsSystem {
  platform: string;
  name: string;
  kind: "server" | "desktop" | "domain";
}

export interface LabsConfiguration {
  file: string;
  /** Labs' own come with their text, others with an address */
  text?: string;
  url?: string;
  /** Labs has changed the file since */
  earlier?: boolean;
}

/** What the runs name: systems, logging setups and configurations by the start of their hash */
export interface LabsSetups {
  systems: Record<string, LabsSystem>;
  setups: Record<string, { platform: string; description: string; sensors: Sensor[] }>;
  configurations: Record<string, LabsConfiguration>;
}

export interface LabsDetail {
  name: string;
  guid: string;
  description: string;
  shell: string;
  admin: boolean;
  command: string;
  platform: LabsPlatform;
  /** Those Atomic Red Team lists the test for */
  platforms: string[];
  runs: LabsRun[];
  system?: string;
  logging?: string;
  counts?: Record<string, number>;
  rules: RuleHit[];
  /** One film for each system it was filmed on. The first is the page's own */
  clips?: LabsClip[];
}

export interface LabsTechnique {
  id: string;
  name: string;
  tactics: string[];
  tests: Record<string, LabsDetail>;
  rules: Record<string, LabsRule>;
  events: LabsEvent[];
}

const base = () => `${import.meta.env.BASE_URL}labs/`;

async function fetchJson<T>(path: string): Promise<T> {
  const res = await fetch(versioned(base() + path));
  if (!res.ok) throw new Error(`The server returned ${res.status} for this recording.`);
  return res.json();
}

let index: Promise<LabsIndex> | undefined;
export function loadLabsIndex(): Promise<LabsIndex> {
  if (!index) {
    index = fetchJson<LabsIndex>("index.json");
    index.catch(() => (index = undefined));
  }
  return index;
}

let setups: Promise<LabsSetups> | undefined;
export function loadLabsSetups(): Promise<LabsSetups> {
  if (!setups) {
    setups = fetchJson<LabsSetups>("setups.json");
    setups.catch(() => (setups = undefined));
  }
  return setups;
}

const techniques = new Map<string, Promise<LabsTechnique>>();
export function loadLabsTechnique(id: string): Promise<LabsTechnique> {
  let hit = techniques.get(id);
  if (!hit) {
    hit = fetchJson<LabsTechnique>(`techniques/${id}.json`);
    hit.catch(() => techniques.delete(id));
    techniques.set(id, hit);
  }
  return hit;
}

const parts = new Map<Part, Promise<EventPart>>();
/** The recorded events of one group of logs */
export function loadEventPart(part: Part): Promise<EventPart> {
  let hit = parts.get(part);
  if (!hit) {
    hit = fetchJson<EventPart>(`events/${part}.json`);
    hit.catch(() => parts.delete(part));
    parts.set(part, hit);
  }
  return hit;
}

/** Where the films are. Their names hold a hash, so an address keeps its content */
const FILMS = import.meta.env.VITE_FILMS ?? "https://films.north.sh/films/";
const LOGS = FILMS.replace(/films\/$/, "logs/");
export const filmUrl = (film: string) => `${FILMS}${film}.mp4`;
export const posterUrl = (film: string, small = false) => `${FILMS}${film}${small ? "-small" : ""}.webp`;

/** "T1059.003-4" gives "T1059.003", and null for anything that is not a test's id */
export function techniqueOf(test: string): string | null {
  return /^(T\d{4}(?:\.\d{3})?)-\d+$/.exec(test)?.[1] ?? null;
}

/** With `on`, the page opens on that system, or on one run of it as "windows-11:audit" */
export const replayLink = (test: string, on?: string) => ({ path: "/labs/replay", query: { test, ...(on && { on }) } });
export const attackUrl = (technique: string) => `https://attack.mitre.org/techniques/${technique.replace(".", "/")}/`;

/** "command-and-control" gives "Command and control" */
export function sentenceCase(slug: string): string {
  const text = slug.replace(/[-_]/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const SHELLS: Record<string, string> = { powershell: "PowerShell", command_prompt: "Command Prompt", bash: "Bash", sh: "sh", manual: "By hand" };
export const shellName = (shell: string) => SHELLS[shell] ?? shell;

/** A Sigma category or service in words: "ps_script" gives "PowerShell script" */
export const logName = (log: string) => sentenceCase(log.replace(/^ps_/, "powershell_")).replace(/powershell/i, "PowerShell");

/** Atomic Red Team breaks some descriptions in the middle of a sentence. Blank lines and lists stay */
export const joinLines = (text: string) => text.trim().replace(/([^\n])[ \t]*\n(?![ \t]*(?:\n|[-*#]|\d+[.)]))[ \t]*/g, "$1 ");

/** The platform of a system's id, such as "macos-15" */
export const platformOf = (system: string): LabsPlatform => (/^macos/.test(system) ? "macos" : /^(ubuntu|debian)/.test(system) ? "linux" : "windows");

/** A readable name for the system a test ran on */
export function systemName(system: string | undefined, platform: LabsPlatform): string {
  if (!system) return platformName(platform);
  if (system.startsWith("domain")) return "Windows domain";
  return system
    .replace(/^windows-server-/, "Windows Server ")
    .replace(/^windows-/, "Windows ")
    .replace(/^ubuntu-/, "Ubuntu ")
    .replace(/^debian-/, "Debian ")
    .replace(/^macos-/, "macOS ");
}

/** "Windows Server 2022 and 2025, Windows 11", for the list. A machine in a domain reads "Windows domain" once */
export function systemList(systems: string[]): string {
  const names = [...new Set(systems.map((s) => (s === "domain-controller" || s.endsWith("-in-domain") ? "Windows domain" : systemName(s, "windows"))))];
  const servers = names.filter((n) => n.startsWith("Windows Server "));
  const rest = names.filter((n) => !servers.includes(n));
  return [...(servers.length ? [servers.map((n, i) => (i ? n.replace("Windows Server ", "") : n)).join(" and ")] : []), ...rest].join(", ");
}

const LOGGING: Record<string, string> = {
  stock: "Windows defaults",
  audit: "Audit policy",
  "sysmon-swift": "Sysmon, SwiftOnSecurity",
  "sysmon-modular": "Sysmon, sysmon-modular",
  "sysmon-full": "Sysmon, every event type",
  "sysmon-full-more-logs": "Sysmon and 26 more logs",
  "sysmon-labs": "Sysmon, Labs' daily use",
  "labs-audit": "auditd, Labs' rules",
  neo23x0: "auditd, Florian Roth's rules",
  "sysmon-files": "auditd and Sysmon",
  "labs-daily": "auditd and Sysmon, daily use",
  eslogger: "Endpoint Security, eslogger",
};
export const loggingName = (logging: string) => LOGGING[logging] ?? sentenceCase(logging);

export interface MatrixSystem extends LabsSystem {
  id: string;
  /** Whether the test was recorded on it at all */
  recorded: boolean;
}

/** The systems and logging setups of a test's runs, and the systems of its platforms that Labs has not run it on */
export function runMatrix(
  test: LabsDetail,
  known: LabsSetups,
): { systems: MatrixSystem[]; setups: string[]; run: (system: string, setup: string) => LabsRun | undefined } {
  const systems = Object.entries(known.systems)
    .map(([id, s]) => ({ ...s, id, recorded: test.runs.some((r) => r.system === id) }))
    .filter((s) => s.recorded || (s.kind !== "domain" && test.platforms.includes(s.platform)));
  return {
    systems: [...systems.filter((s) => s.recorded), ...systems.filter((s) => !s.recorded)],
    setups: Object.keys(known.setups).filter((setup) => test.runs.some((r) => r.logging === setup)),
    run: (system, setup) => test.runs.find((r) => r.system === system && r.logging === setup),
  };
}

/** The run that the page's events and counts come from, or else the one that logged most */
export function mainRun(test: LabsDetail): LabsRun | undefined {
  return test.runs.find((r) => r.system === test.system && r.logging === test.logging) ?? [...test.runs].sort((a, b) => b.events - a.events)[0];
}

/** The run an address names, see replayLink. Without a logging setup, the one that logged most on that system */
export function runOn(test: LabsDetail, on: string): LabsRun | undefined {
  const [system, logging] = on.split(":");
  const main = mainRun(test);
  if (!logging && main?.system === system) return main;
  return test.runs.filter((r) => r.system === system && (!logging || r.logging === logging)).sort((a, b) => b.events - a.events)[0];
}

/** The platforms a test ran on, the page's own first */
export const platformsOf = (t: LabsTest): LabsPlatform[] => [...new Set([t.platform, ...t.on.map(platformOf)])];

/** The system to open a test on when the list is filtered by system and the page would start on another */
export function systemWanted(t: LabsTest, wanted: string[]): string | undefined {
  const fit = (system: string) => wanted.includes(system) || wanted.includes(platformOf(system));
  if (!wanted.length || (t.system ? fit(t.system) : wanted.includes(t.platform))) return undefined;
  return t.on.find(fit);
}

/** Where a match opens: the run the reader chose, or else one that logged the rule's match and has its log public */
export function logRun(test: LabsDetail, rule: string, picked?: LabsRun): LabsRun | undefined {
  if (picked) return picked.log && picked;
  const main = mainRun(test);
  const logged = test.runs.filter((r) => r.log).sort((a, b) => Number(b === main) - Number(a === main));
  return logged.find((r) => r.rules.includes(rule)) ?? logged[0];
}

/** The run's own film, or else another of the test. The logging setups of a system share one, as films show the screen alone */
export function filmOf(test: LabsDetail, run: LabsRun | undefined): LabsClip | undefined {
  return test.clips?.find((c) => c.system === run?.system) ?? test.clips?.[0];
}

export interface Condition {
  sensor: Sensor;
  label: string;
  on: boolean;
}

const SENSORS: Record<string, [Sensor, string][]> = {
  windows: [
    ["command-lines", "Command lines in 4688"],
    ["audit-policy", "Advanced audit policy"],
    ["powershell", "PowerShell script blocks"],
    ["sysmon", "Sysmon"],
    ["more-logs", "AppLocker, NTLM and 24 more logs"],
  ],
  linux: [
    ["auditd", "auditd"],
    ["sysmon", "Sysmon for Linux"],
  ],
  macos: [["endpoint-security", "Endpoint Security"]],
  other: [
    ["kubernetes-audit", "Kubernetes audit log"],
    ["falco", "Falco"],
    ["hubble", "Hubble"],
    ["tetragon", "Tetragon"],
  ],
};

/** What was logged in a run and what was off. The rarer sensors are named only where they ran */
export function conditions(run: LabsRun, known: LabsSetups): Condition[] {
  const setup = known.setups[run.logging];
  if (!setup) return [];
  const usual = SENSORS[setup.platform] ?? [];
  return [...usual, ...SENSORS.other.filter(([s]) => setup.sensors.includes(s))].map(([sensor, label]) => ({
    sensor,
    label,
    on: setup.sensors.includes(sensor),
  }));
}

/** The lab ends a test that runs too long with 124 */
export const exitText = (exit: number) => (exit === 124 ? `Stopped at the time limit, exit code ${exit}` : `Exit code ${exit}`);

/** 34 gives "0:34" */
export function clock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Within one list any value will do, and every list that names something has to fit */
export interface LabsFilter {
  search?: string;
  /** Systems it was recorded on, or a whole platform such as "windows" */
  system?: string[];
  tactic?: string[];
  level?: string[];
  /** "film", "rules" */
  has?: string[];
}
export type LabsFacet = "system" | "tactic" | "level" | "has";
export const LABS_FACETS: LabsFacet[] = ["system", "tactic", "level", "has"];
export type LabsSort = "best" | "technique" | "rules" | "level";

/** The values a test has under one facet */
function facetValues(t: LabsTest, facet: LabsFacet): string[] {
  if (facet === "system") return [...platformsOf(t), ...t.on];
  if (facet === "tactic") return t.tactics;
  if (facet === "level") return t.level ? [t.level] : [];
  return [...(t.seconds ? ["film"] : []), ...(t.rules ? ["rules"] : [])];
}
function fits(t: LabsTest, filter: LabsFilter, facet: LabsFacet): boolean {
  const wanted = filter[facet];
  if (!wanted?.length) return true;
  const values = facetValues(t, facet);
  // A film and a match are two things to ask for at once
  return facet === "has" ? wanted.every((v) => values.includes(v)) : wanted.some((v) => values.includes(v));
}

const wordsOf = (search = "") => search.toLowerCase().split(/\s+/).filter(Boolean);

/** How well a test fits the search, 0 when a word is missing. Its id counts most, then its name, then the rest */
function score(t: LabsTest, technique: string, words: string[]): number {
  if (!words.length) return 1;
  const id = t.id.toLowerCase();
  const name = t.name.toLowerCase();
  const rest = [technique, ...t.tactics.map((x) => x.replace(/-/g, " ")), systemList(t.on), t.platform, ...t.on.map(platformOf)].join(" ").toLowerCase();
  let sum = 0;
  for (const w of words) {
    if (id === w) sum += 100;
    else if (id.startsWith(w)) sum += 40;
    else if (new RegExp(`(^|[^a-z0-9])${w.replace(/[^a-z0-9]/g, "\\$&")}`).test(name)) sum += 20;
    // "clickfix" also finds "Click-Fix"
    else if (name.includes(w) || name.replaceAll("-", "").includes(w)) sum += 10;
    else if (technique.toLowerCase().includes(w)) sum += 5;
    else if (rest.includes(w)) sum += 2;
    else return 0;
  }
  return sum;
}

/** The tests a filter keeps. "best" puts the closest matches first, and those with a clip before those without */
export function filterTests(all: LabsIndex, filter: LabsFilter, sort: LabsSort = "best"): LabsTest[] {
  const words = wordsOf(filter.search);
  const kept = all.tests
    .filter((t) => LABS_FACETS.every((f) => fits(t, filter, f)))
    .map((t) => ({ t, score: score(t, all.techniques[techniqueOf(t.id) ?? ""] ?? "", words) }))
    .filter((k) => k.score > 0);
  const film = (t: LabsTest) => (t.seconds ? 1 : 0);
  if (sort === "best") kept.sort((a, b) => b.score - a.score || film(b.t) - film(a.t));
  if (sort === "rules") kept.sort((a, b) => b.t.rules - a.t.rules);
  if (sort === "level") kept.sort((a, b) => LEVELS.indexOf(b.t.level ?? "") - LEVELS.indexOf(a.t.level ?? "") || b.t.rules - a.t.rules);
  return kept.map((k) => k.t);
}

/** How many tests each value of a facet would leave, given the other filters */
export function labsFacets(all: LabsIndex, filter: LabsFilter): Record<LabsFacet, Record<string, number>> {
  const counts: Record<LabsFacet, Record<string, number>> = { system: {}, tactic: {}, level: {}, has: {} };
  for (const facet of LABS_FACETS) {
    for (const t of filterTests(all, { ...filter, [facet]: undefined }, "technique"))
      for (const v of facetValues(t, facet)) counts[facet][v] = (counts[facet][v] ?? 0) + 1;
  }
  return counts;
}

export interface LabsSuggestion {
  kind: "technique" | "tactic";
  id: string;
  label: string;
  count: number;
}

/** Tactics and techniques whose name or number holds every word of the search */
export function suggest(all: LabsIndex, search: string, limit = 7): LabsSuggestion[] {
  const words = wordsOf(search);
  if (!words.length) return [];
  const tactics = new Map<string, number>();
  const techniques = new Map<string, number>();
  const add = (map: Map<string, number>, key: string) => map.set(key, (map.get(key) ?? 0) + 1);
  for (const t of all.tests) {
    t.tactics.forEach((x) => add(tactics, x));
    add(techniques, techniqueOf(t.id) ?? "");
  }
  const has = (text: string) => words.every((w) => text.toLowerCase().includes(w));
  return [
    ...[...tactics].filter(([id]) => has(sentenceCase(id))).map(([id, count]) => ({ kind: "tactic" as const, id, label: sentenceCase(id), count })),
    ...[...techniques]
      .filter(([id]) => has(`${id} ${all.techniques[id] ?? ""}`))
      .map(([id, count]) => ({ kind: "technique" as const, id, label: all.techniques[id] ?? id, count }))
      .sort((a, b) => b.count - a.count),
  ].slice(0, limit);
}

/** A text cut where the search's words are, to mark them */
export function markWords(text: string, search: string): { text: string; hit: boolean }[] {
  const words = wordsOf(search).map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (!words.length) return [{ text, hit: false }];
  return text
    .split(new RegExp(`(${words.join("|")})`, "i"))
    .map((part, i) => ({ text: part, hit: i % 2 === 1 }))
    .filter((p) => p.text);
}

const TACTIC_HUES: Record<string, number> = {
  reconnaissance: 230, "initial-access": 200, execution: 85, persistence: 145, "privilege-escalation": 120, stealth: 285,
  "defense-evasion": 285, "defense-impairment": 25, "credential-access": 65, discovery: 245, "lateral-movement": 175, collection: 330,
  "command-and-control": 265, exfiltration: 350, impact: 10,
}; // prettier-ignore
/** The colour of a tactic's icon, readable on light and dark */
export const tacticColor = (tactic: string) => `oklch(0.62 0.15 ${TACTIC_HUES[tactic] ?? 250})`;

/** Whether every match of the rule in the recording is this test's: it set the rule off, and no other test ran then */
const isAlone = (hit: RuleHit) => Boolean(hit.caused) && !hit.shared?.length && !hit.own && !hit.on;

export interface TimelineMark {
  rule: string;
  /** Seconds after the first match */
  offset: number;
}

/** The matches that only this test can have caused, in order, counted from the first one */
export function matchTimeline(hits: RuleHit[]): TimelineMark[] {
  const marks = hits.filter(isAlone).flatMap((h) => h.at.map((at) => ({ rule: h.id, at })));
  if (!marks.length) return [];
  marks.sort((a, b) => a.at - b.at);
  // Matches from recordings hours or days apart share no axis
  if (marks.at(-1)!.at - marks[0].at > 3600) return [];
  return marks.map((m) => ({ rule: m.rule, offset: m.at - marks[0].at }));
}

/** Where playback goes on when `time` is inside a stretch without movement, or null. The first and last second of it still play. */
export function skipIdleTo(time: number, idle: [number, number][]): number | null {
  const span = idle.find(([from, to]) => time >= from + 1 && time < to - 1.2);
  return span ? span[1] - 1 : null;
}

/** The last moment that has begun at `time`, or -1 */
export function currentMoment(time: number, moments: { at: number }[]): number {
  return moments.filter((m) => m.at <= time + 0.05).length - 1;
}

const FIRST_FIELDS = [
  "EventID", "Channel", "Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "TargetFilename", "TargetObject", "Details",
  "ScriptBlockText", "Payload", "ImageLoaded", "DestinationIp", "DestinationPort", "QueryName", "ServiceName", "ImagePath", "TaskName", "type",
  "TimeCreated", "timestamp",
]; // prettier-ignore

/** An event's filled fields, those that rules read most first */
export function eventFields(event: LabsEvent): { name: string; value: string; first: boolean }[] {
  const rank = (name: string) => (FIRST_FIELDS.includes(name) ? FIRST_FIELDS.indexOf(name) : FIRST_FIELDS.length);
  return Object.entries(event)
    .filter(([, value]) => value !== "" && value !== null && value !== undefined)
    .sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b))
    .map(([name, value]) => ({ name, value: typeof value === "object" ? JSON.stringify(value) : String(value), first: FIRST_FIELDS.includes(name) }));
}

/** The rule on GitHub, at the commit the recordings were checked against. Labs' own have no public page */
export interface EventRow {
  event: LabsEvent;
  /** Seconds since 1970 */
  at: number;
  rules: string[];
}

/** The published events behind some matches, oldest first, each with the rules that matched it */
export function eventRows(hits: RuleHit[], events: LabsEvent[]): EventRow[] {
  const rows = new Map<number, EventRow>();
  for (const h of hits) {
    const row = rows.get(h.event);
    if (row) {
      row.rules.push(h.id);
      continue;
    }
    const event = events[h.event];
    const logged = typeof event.timestamp === "number" ? event.timestamp : Date.parse(String(event.TimeCreated)) / 1000;
    rows.set(h.event, { event, at: Number.isFinite(logged) ? logged : h.at[0], rules: [h.id] });
  }
  return [...rows.values()].sort((a, b) => a.at - b.at);
}

/**
 * When each event comes up in a replay that runs from start to end. The spacing is the logged one, shrunk when
 * it does not fit, with room to see events that were logged at once
 */
export function eventCues(rows: EventRow[], start: number, end: number): number[] {
  if (!rows.length) return [];
  const room = Math.max(0, end - start);
  const gap = Math.min(0.9, room / rows.length);
  // A recording can hold events hours apart, and nobody waits for those
  let offset = 0;
  const offsets = rows.map((row, i) => (offset += i ? Math.min(2, row.at - rows[i - 1].at) : 0));
  const scale = offset > room ? room / offset : 1;
  let last = start - gap;
  return offsets.map((o, i) => (last = Math.min(Math.max(last + gap, start + o * scale), end - (rows.length - 1 - i) * gap)));
}
const SUMMARY_FIELDS = [
  "CommandLine", "ScriptBlockText", "proctitle", "TargetObject", "TargetFilename", "PipeName", "QueryName", "DestinationHostname", "DestinationIp",
  "ImageLoaded", "ImagePath", "TaskName", "TargetImage", "Payload", "Data", "Query", "ShareName", "ObjectName", "TargetUserName", "Image", "exe", "name",
]; // prettier-ignore
/** The one value that tells an event from its neighbours */
export function eventSummary(event: LabsEvent): string {
  const args = Object.keys(event).filter((k) => /^a\d+$/.test(k));
  const field = SUMMARY_FIELDS.find((f) => event[f] && event[f] !== "-");
  let text: string;
  if (event.type === "EXECVE" && args.length)
    text = args
      .sort((a, b) => Number(a.slice(1)) - Number(b.slice(1)))
      .map((k) => event[k])
      .join(" ");
  else if (field) text = `${event[field]}${field === "TargetObject" && event.Details ? ` = ${event.Details}` : ""}`;
  else
    text = eventFields(event)
      .filter((f) => !["EventID", "Channel", "TimeCreated", "timestamp", "type"].includes(f.name))
      .slice(0, 3)
      .map((f) => `${f.name}=${f.value}`)
      .join(" ");
  return text.replace(/\s+/g, " ").trim();
}
/** The whole log of a run, one raw event per line, gzipped */
export const runLogUrl = (test: string, run: LabsRun | undefined) => run?.log && `${LOGS}${test}-${run.system}-${run.logging}-${run.log.hash}.jsonl.gz`;
export const fileSize = (bytes: number) => (bytes < 1e6 ? `${Math.max(1, Math.round(bytes / 1e3))} KB` : `${(bytes / 1e6).toFixed(1)} MB`);
/** The published events of a technique's tests */
export const rawEventsUrl = (technique: string) => `https://github.com/northsh/detection.studio/raw/main/public/labs/techniques/${technique}.json`;

/** Invoke-AtomicRedTeam's commands for one test. By its GUID, as Atomic Red Team renumbers tests */
export function invokeAtomic(technique: string, guid: string, known?: { needs: string[]; cleanup: boolean }): string {
  const run = `Invoke-AtomicTest ${technique} -TestGuids ${guid}`;
  return [known?.needs.length && `${run} -GetPrereqs`, run, known?.cleanup && `${run} -Cleanup`].filter(Boolean).join("\n");
}

export const ruleUrl = (rule: LabsRule, sigma: string) => (rule.source === "sigmahq" ? `https://github.com/SigmaHQ/sigma/blob/${sigma}/${rule.path}` : null);
export const rawUrl = (rule: LabsRule, sigma: string) => `https://raw.githubusercontent.com/SigmaHQ/sigma/${sigma}/${rule.path}`;

/** A Studio workspace with the rule and the whole log of a run, or the event it matched where the log is not public */
export function labsSeed(test: string, rule: LabsRule, yaml: string, events: string, siem: string, log?: RunLog): ExampleSeed {
  const file = rule.path
    .split("/")
    .pop()!
    .replace(/\.ya?ml$/i, "");
  return {
    name: rule.title,
    siem,
    pipelines: [],
    files: [{ name: file, content: yaml, type: "sigma" }],
    events,
    ...(log && { log }),
    origin: `labs/${test}/${file}`,
  };
}
