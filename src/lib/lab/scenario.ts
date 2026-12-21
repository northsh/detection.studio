/** Lab tests (lab/scenarios/*.yml, imported atomics, the user's own): commands run in the guest, and the rules graded on what they logged. */
import * as yaml from "js-yaml";
import { MARKER_TAG, type LabEvent } from "./ingest";
import { detect, lintRule, parseRules, type Detection, type CorrelateRules, type EvaluateRules, type LabRule } from "./rules";

export interface ScenarioStep {
  /** Shown in place of the command when the command is a script. */
  name?: string;
  /** A command typed at the guest's root shell, or a script of several lines run from a file. */
  run: string;
  /** The shell a script runs under. */
  shell?: "sh" | "bash";
  /** `fire`: a rule should match an event from this step. `silent`: no rule should. Left out: the step is only observed. */
  expect?: "fire" | "silent";
  note?: string;
  /** Run after the step is graded; its events are not. */
  cleanup?: string;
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
  /** The Sigma rules under test: one YAML document each, separated by `---`. */
  rule: string;
  /** Also evaluate a rule pack, by name. */
  pack?: string;
  /**
   * Set on a scenario that shows a detection gap: the reason the rule gets a
   * step wrong. Such a scenario must get at least one step wrong, so a gap
   * that closes (a new image, a changed rule) is noticed.
   */
  gap?: string;
  /** Where the test came from. */
  origin?: "builtin" | "atomic" | "custom";
}

export function validateScenario(doc: Partial<Scenario>): Scenario {
  for (const key of ["id", "title"] as const) if (typeof doc[key] !== "string" || !doc[key]) throw new Error(`test: missing ${key}`);
  if (!Array.isArray(doc.steps) || !doc.steps.length) throw new Error(`test ${doc.id}: no steps`);
  for (const step of doc.steps) {
    if (typeof step.run !== "string" || !step.run.trim()) throw new Error(`test ${doc.id}: a step has no run command`);
    if (step.expect !== undefined && step.expect !== "fire" && step.expect !== "silent") throw new Error(`test ${doc.id}: expect must be fire or silent`);
  }
  return { summary: "", rule: "", ...doc } as Scenario;
}

export function parseScenario(text: string): Scenario {
  return validateScenario(yaml.load(text) as Partial<Scenario>);
}

/** What the runner needs from the guest. */
export interface Guest {
  /** Type a command at the root shell and wait for the prompt. `hidden` keeps it off the terminal. */
  run(command: string, hidden?: boolean): Promise<void>;
  /** Write a file into the guest's file system. */
  writeFile(path: string, content: string): Promise<void>;
  /** Every event received so far, in order of arrival. */
  events(): LabEvent[];
  /** Resolves when `predicate` holds for the events, or rejects after `ms`. */
  waitFor(predicate: (events: LabEvent[]) => boolean, ms: number): Promise<void>;
}

export interface StepResult {
  step: ScenarioStep;
  /** Every event the guest logged while the step ran. */
  window: LabEvent[];
  /** The ones a rule's logsource reads. */
  events: LabEvent[];
  /** Rules that matched, each with its events. */
  detections: Detection[];
  /** Events any rule matched. */
  matched: LabEvent[];
  fired: boolean;
  /** Whether the outcome is the expected one. Null for a step with no expectation. */
  pass: boolean | null;
}

export interface ScenarioResult {
  scenario: Scenario;
  steps: StepResult[];
  /** No step is wrong. */
  pass: boolean;
  /** Rules the evaluator rejected. */
  ruleErrors: string[];
  error?: string;
}

/** True for the runner's own marker commands and messages, which are not telemetry of the attack. */
export function isMarker(event: LabEvent): boolean {
  return event.marker === true || (event.source === "syslog" && event.app === MARKER_TAG);
}

let counter = 0;
const token = (prefix: string) => `${prefix}${++counter}-${Date.now().toString(36)}`;

/**
 * Log a marker through the guest and wait until it has come back on both
 * paths: as a syslog message, and as the execve of `logger` in the audit
 * stream. Audit records arrive in order, so every record of the commands run
 * before the marker has arrived by then.
 */
async function mark(guest: Guest): Promise<number> {
  const id = token("m");
  await guest.run(`logger -t ${MARKER_TAG} ${id}`, true);
  const inSyslog = (e: LabEvent) => e.source === "syslog" && e.app === MARKER_TAG && String(e.data.message).includes(id);
  const inAudit = (e: LabEvent) => e.source === "process_creation" && String(e.data.CommandLine).includes(id);
  await guest.waitFor((events) => events.some(inSyslog) && events.some(inAudit), 30_000);
  return guest.events().at(-1)?.id ?? 0;
}

/** The directory in the guest that scripts are written to (lab/vm/Dockerfile). */
export const SCRIPT_DIR = "/var/lab";

/** One line goes to the prompt as typed. A script of several lines is written to a file and run from it, so shell prompts for continuation lines cannot stall the runner. */
async function execute(guest: Guest, command: string, shell: "sh" | "bash" = "sh") {
  const text = command.trim();
  if (!text.includes("\n")) return guest.run(text);
  const path = `${SCRIPT_DIR}/${token("step")}.sh`;
  await guest.writeFile(path, text + "\n");
  return guest.run(`${shell} ${path}`);
}

export interface RunOptions {
  /** Rules evaluated in addition to the test's own (a rule pack). */
  extraRules?: LabRule[];
  onStep?: (index: number) => void;
  /** Grades the correlation rules among the test's rules. */
  correlate?: CorrelateRules;
}

/** Run a test's commands in the guest and grade the rules on each step. */
export async function runScenario(scenario: Scenario, guest: Guest, evaluate: EvaluateRules, options: RunOptions = {}): Promise<ScenarioResult> {
  const steps: StepResult[] = [];
  const ruleErrors = new Set<string>();
  try {
    const own = parseRules(scenario.rule);
    for (const rule of own) {
      const problem = lintRule(rule);
      if (problem) ruleErrors.add(`${rule.title}: ${problem}`);
    }
    const rules = [...own, ...(options.extraRules ?? [])];
    for (const command of scenario.setup ?? []) await execute(guest, command);
    let from = await mark(guest);
    for (const [index, step] of scenario.steps.entries()) {
      options.onStep?.(index);
      await execute(guest, step.run, step.shell);
      const to = await mark(guest);
      const window = guest.events().filter((e) => e.id > from && e.id <= to && !isMarker(e));
      const { detections, read, errors } = await detect(rules, window, evaluate, options.correlate);
      for (const e of errors) ruleErrors.add(e);
      const matched = [...new Set(detections.flatMap((d) => d.events))];
      const fired = detections.length > 0;
      steps.push({ step, window, events: read, detections, matched, fired, pass: step.expect ? fired === (step.expect === "fire") : null });
      if (step.cleanup) {
        await execute(guest, step.cleanup, step.shell);
        from = await mark(guest);
      } else from = to;
    }
  } catch (e) {
    return { scenario, steps, pass: false, ruleErrors: [...ruleErrors], error: e instanceof Error ? e.message : String(e) };
  }
  return { scenario, steps, pass: steps.every((s) => s.pass !== false), ruleErrors: [...ruleErrors] };
}

/**
 * Grade a finished run again with the scenario's rules as they are now, from
 * the events each step recorded. The guest is not involved, so an edited rule
 * gets its verdict in milliseconds.
 */
export async function regrade(
  scenario: Scenario,
  previous: ScenarioResult,
  evaluate: EvaluateRules,
  extraRules: LabRule[] = [],
  correlate?: CorrelateRules,
): Promise<ScenarioResult> {
  const ruleErrors = new Set<string>();
  const own = parseRules(scenario.rule);
  for (const rule of own) {
    const problem = lintRule(rule);
    if (problem) ruleErrors.add(`${rule.title}: ${problem}`);
  }
  const rules = [...own, ...extraRules];
  const steps: StepResult[] = [];
  for (const before of previous.steps) {
    const { detections, read, errors } = await detect(rules, before.window, evaluate, correlate);
    for (const e of errors) ruleErrors.add(e);
    const fired = detections.length > 0;
    const { step, window } = before;
    steps.push({
      step,
      window,
      events: read,
      detections,
      matched: [...new Set(detections.flatMap((d) => d.events))],
      fired,
      pass: step.expect ? fired === (step.expect === "fire") : null,
    });
  }
  return { scenario, steps, pass: steps.every((s) => s.pass !== false), ruleErrors: [...ruleErrors] };
}

/** Whether a result is the one the scenario describes: no step wrong, or for a `gap` scenario at least one wrong. */
export function scenarioOutcome(result: ScenarioResult): { ok: boolean; label: string } {
  if (result.error) return { ok: false, label: result.error };
  const graded = result.steps.filter((s) => s.pass !== null);
  const wrong = graded.filter((s) => !s.pass).length;
  if (result.scenario.gap)
    return wrong ? { ok: true, label: `known gap, ${wrong} of ${graded.length} steps wrong` } : { ok: false, label: "marked as a gap, but every step passed" };
  if (!graded.length) return { ok: true, label: `observed, ${result.steps.filter((s) => s.fired).length} of ${result.steps.length} steps detected` };
  return wrong ? { ok: false, label: `${wrong} of ${graded.length} steps wrong` } : { ok: true, label: "every step as expected" };
}
