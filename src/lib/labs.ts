/**
 * The Labs section: recordings of Atomic Red Team tests, with the Sigma rules each one set off.
 * scripts/import-labs.py writes the data (public/labs) from the private northsh/labs repository.
 */
import { versioned } from "@/lib/versioned";
import type { ExampleSeed } from "@/lib/docsExamples";
import type { EventPart } from "@/lib/insights/datasets";
import type { Part } from "@/lib/insights/logSource";

export type Level = "informational" | "low" | "medium" | "high" | "critical";
export type LabsPlatform = "windows" | "linux";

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
  rules: number;
  level?: Level;
  /** Length of the clip. Tests without one were recorded as logs only */
  seconds?: number;
}

export interface LabsIndex {
  /** The SigmaHQ commit the rules come from */
  sigma: string;
  atomics: string;
  imported: string;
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
}

export interface LabsClip {
  seconds: number;
  system: string;
  command: string;
  exit: number;
  /** Stretches in which nothing moves, as [from, to] */
  idle: [number, number][];
  moments: { at: number; text: string }[];
}

export interface LabsDetail {
  name: string;
  guid: string;
  description: string;
  shell: string;
  admin: boolean;
  command: string;
  platform: LabsPlatform;
  system?: string;
  logging?: string;
  counts?: Record<string, number>;
  rules: RuleHit[];
  clip?: LabsClip;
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

export const clipUrl = (test: string) => versioned(`${base()}clips/${test}.mp4`);
export const posterUrl = (test: string, small = false) => versioned(`${base()}clips/${test}${small ? "-small" : ""}.webp`);

/** "T1059.003-4" gives "T1059.003", and null for anything that is not a test's id */
export function techniqueOf(test: string): string | null {
  return /^(T\d{4}(?:\.\d{3})?)-\d+$/.exec(test)?.[1] ?? null;
}

export const replayLink = (test: string) => ({ path: "/labs/replay", query: { test } });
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

/** A readable name for the system a test ran on */
export function systemName(system: string | undefined, platform: LabsPlatform): string {
  if (!system) return platform === "linux" ? "Linux" : "Windows";
  if (system.startsWith("domain")) return "Windows domain";
  return system
    .replace(/^windows-server-/, "Windows Server ")
    .replace(/^windows-/, "Windows ")
    .replace(/^ubuntu-/, "Ubuntu ")
    .replace(/^debian-/, "Debian ");
}

const LOGGING: Record<string, string> = {
  "sysmon-full": "Sysmon with every event type on",
  "sysmon-full-more-logs": "Sysmon with every event type on, and more Windows logs",
  "labs-audit": "auditd with Labs' rules",
};
export const loggingName = (logging: string) => LOGGING[logging] ?? logging;

/** 34 gives "0:34" */
export function clock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export interface LabsFilter {
  search?: string;
  video?: boolean;
  platform?: string;
  tactic?: string;
}

/** The tests a filter keeps: those with a clip first, then by technique. Every word of the search has to occur. */
export function filterTests(all: LabsIndex, filter: LabsFilter): LabsTest[] {
  const words = (filter.search ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  const kept = all.tests.filter((t) => {
    if (filter.video && !t.seconds) return false;
    if (filter.platform && t.platform !== filter.platform) return false;
    if (filter.tactic && !t.tactics.includes(filter.tactic)) return false;
    if (!words.length) return true;
    const text = `${t.id} ${t.name} ${all.techniques[techniqueOf(t.id) ?? ""] ?? ""}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });
  return [...kept.filter((t) => t.seconds), ...kept.filter((t) => !t.seconds)];
}

/** Whether a match can only come from this test */
export const isExclusive = (hit: RuleHit) => !hit.shared?.length && !hit.own;

export interface TimelineMark {
  rule: string;
  /** Seconds after the first match */
  offset: number;
}

/** The matches that only this test can have caused, in order, counted from the first one */
export function matchTimeline(hits: RuleHit[]): TimelineMark[] {
  const marks = hits.filter(isExclusive).flatMap((h) => h.at.map((at) => ({ rule: h.id, at })));
  if (!marks.length) return [];
  marks.sort((a, b) => a.at - b.at);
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
export const ruleUrl = (rule: LabsRule, sigma: string) => (rule.source === "sigmahq" ? `https://github.com/SigmaHQ/sigma/blob/${sigma}/${rule.path}` : null);
export const rawUrl = (rule: LabsRule, sigma: string) => `https://raw.githubusercontent.com/SigmaHQ/sigma/${sigma}/${rule.path}`;

/** A Studio workspace with the rule and the event it matched */
export function labsSeed(test: string, rule: LabsRule, yaml: string, event: LabsEvent, siem: string): ExampleSeed {
  const file = rule.path
    .split("/")
    .pop()!
    .replace(/\.ya?ml$/i, "");
  return {
    name: rule.title,
    siem,
    pipelines: [],
    files: [{ name: file, content: yaml, type: "sigma" }],
    events: JSON.stringify(event),
    origin: `labs/${test}/${file}`,
  };
}
