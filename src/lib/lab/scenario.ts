/** Lab scenarios (lab/scenarios/*.yml): commands run in the guest, and whether the rule should fire on each. */
import * as yaml from "js-yaml";
import { MARKER_TAG, eventsFor, type LabEvent } from "./ingest";

export interface ScenarioStep {
  /** The command typed at the guest's root shell. */
  run: string;
  /** `fire`: the rule should match an event from this command. `silent`: it should match none. */
  expect: "fire" | "silent";
  note?: string;
}

export interface Scenario {
  id: string;
  title: string;
  /** ATT&CK technique ID. */
  attack?: string;
  summary: string;
  /** Commands run once before the steps; their events are not graded. */
  setup?: string[];
  steps: ScenarioStep[];
  /** The Sigma rule under test, as YAML. */
  rule: string;
  /**
   * Set on a scenario that shows a detection gap: the reason the rule gets a
   * step wrong. Such a scenario must get at least one step wrong, so a gap
   * that closes (a new image, a changed rule) is noticed.
   */
  gap?: string;
}

export function parseScenario(text: string): Scenario {
  const doc = yaml.load(text) as Partial<Scenario>;
  for (const key of ["id", "title", "summary", "rule"] as const) if (typeof doc[key] !== "string") throw new Error(`scenario: missing ${key}`);
  if (!Array.isArray(doc.steps) || !doc.steps.length) throw new Error(`scenario ${doc.id}: no steps`);
  for (const step of doc.steps) {
    if (typeof step.run !== "string") throw new Error(`scenario ${doc.id}: a step has no run command`);
    if (step.expect !== "fire" && step.expect !== "silent") throw new Error(`scenario ${doc.id}: expect must be fire or silent`);
  }
  return doc as Scenario;
}

export function ruleLogsource(rule: string): { product?: string; category?: string; service?: string } {
  const doc = yaml.load(rule) as { logsource?: Record<string, string> } | undefined;
  return doc?.logsource ?? {};
}

/** Evaluates one rule against events and returns the indexes of the events that matched. */
export type Evaluate = (rule: string, events: Record<string, unknown>[]) => Promise<{ matches: number[]; error?: string }>;

/** What the runner needs from the guest. */
export interface Guest {
  /** Type a command at the root shell and wait for the prompt. */
  run(command: string): Promise<void>;
  /** Every event received so far, in order of arrival. */
  events(): LabEvent[];
  /** Resolves when `predicate` holds for the events, or rejects after `ms`. */
  waitFor(predicate: (events: LabEvent[]) => boolean, ms: number): Promise<void>;
}

export interface StepResult {
  step: ScenarioStep;
  /** Events the guest logged while the command ran, of the kind the rule reads. */
  events: LabEvent[];
  /** The ones the rule matched. */
  matched: LabEvent[];
  fired: boolean;
  /** Whether the outcome is the expected one. */
  pass: boolean;
}

export interface ScenarioResult {
  scenario: Scenario;
  steps: StepResult[];
  pass: boolean;
  error?: string;
}

/** True for the runner's own marker commands and messages, which are not telemetry of the attack. */
export function isMarker(event: LabEvent): boolean {
  if (event.source === "syslog") return event.app === MARKER_TAG;
  if (event.source === "process_creation") return String(event.data.CommandLine).includes(MARKER_TAG);
  return Object.values(event.data).some((v) => v === MARKER_TAG);
}

let markerCount = 0;

/**
 * Log a marker through the guest and wait until it has come back on both
 * paths: as a syslog message, and as the execve of `logger` in the audit
 * stream. Audit records arrive in order, so every record of the commands run
 * before the marker has arrived by then.
 */
async function mark(guest: Guest): Promise<number> {
  const token = `m${++markerCount}-${Date.now().toString(36)}`;
  await guest.run(`logger -t ${MARKER_TAG} ${token}`);
  const inSyslog = (e: LabEvent) => e.source === "syslog" && e.app === MARKER_TAG && String(e.data.message).includes(token);
  const inAudit = (e: LabEvent) => e.source === "process_creation" && String(e.data.CommandLine).includes(token);
  await guest.waitFor((events) => events.some(inSyslog) && events.some(inAudit), 30_000);
  return guest.events().at(-1)?.id ?? 0;
}

/** Run a scenario's commands in the guest and grade the rule on each step. */
export async function runScenario(scenario: Scenario, guest: Guest, evaluate: Evaluate, onStep?: (index: number) => void): Promise<ScenarioResult> {
  const logsource = ruleLogsource(scenario.rule);
  const steps: StepResult[] = [];
  try {
    for (const command of scenario.setup ?? []) await guest.run(command);
    let from = await mark(guest);
    for (const [index, step] of scenario.steps.entries()) {
      onStep?.(index);
      await guest.run(step.run);
      const to = await mark(guest);
      const window = guest.events().filter((e) => e.id > from && e.id <= to && !isMarker(e));
      const events = eventsFor(logsource, window);
      const result = events.length
        ? await evaluate(
            scenario.rule,
            events.map((e) => e.data),
          )
        : { matches: [] };
      if (result.error) throw new Error(result.error);
      const matched = result.matches.map((i) => events[i]);
      const fired = matched.length > 0;
      steps.push({ step, events, matched, fired, pass: fired === (step.expect === "fire") });
      from = to;
    }
  } catch (e) {
    return { scenario, steps, pass: false, error: e instanceof Error ? e.message : String(e) };
  }
  return { scenario, steps, pass: steps.every((s) => s.pass) };
}

/** Whether a result is the one the scenario describes: every step right, or for a `gap` scenario at least one wrong. */
export function scenarioOutcome(result: ScenarioResult): { ok: boolean; label: string } {
  if (result.error) return { ok: false, label: result.error };
  const wrong = result.steps.filter((s) => !s.pass).length;
  if (result.scenario.gap)
    return wrong
      ? { ok: true, label: `known gap, ${wrong} of ${result.steps.length} steps wrong` }
      : { ok: false, label: "marked as a gap, but every step passed" };
  return wrong ? { ok: false, label: `${wrong} of ${result.steps.length} steps wrong` } : { ok: true, label: "every step as expected" };
}
