/** Atomic Red Team techniques (redcanaryco/atomic-red-team, atomics/<id>/<id>.yaml) as lab tests. */
import * as yaml from "js-yaml";
import { validateScenario, type Scenario, type ScenarioStep } from "./scenario";

interface AtomicTest {
  name: string;
  auto_generated_guid?: string;
  description?: string;
  supported_platforms?: string[];
  input_arguments?: Record<string, { default?: unknown }>;
  dependency_executor_name?: string;
  dependencies?: { description?: string; prereq_command?: string; get_prereq_command?: string }[];
  executor?: { name?: string; command?: string; cleanup_command?: string; elevation_required?: boolean };
}

interface AtomicTechnique {
  attack_technique: string;
  display_name: string;
  atomic_tests?: AtomicTest[];
}

export const ATOMIC_ID = /^T\d{4}(\.\d{3})?$/;

export const atomicUrl = (id: string, commit = "master") => `https://raw.githubusercontent.com/redcanaryco/atomic-red-team/${commit}/atomics/${id}/${id}.yaml`;

/** Replace #{name} with the argument's default. PathToAtomicsFolder has no meaning in the guest and is left for the reader to see. */
function fill(text: string, args: AtomicTest["input_arguments"]): string {
  return text.replace(/#\{([^}]+)\}/g, (whole, name: string) => (args?.[name]?.default !== undefined ? String(args[name].default) : whole));
}

/**
 * A test's dependencies as one script: each check runs, and its "get" command
 * only when the check fails. Dependencies written for another shell
 * (PowerShell) are left out, with a note.
 */
function prerequisites(test: AtomicTest): { prereq?: string; note?: string } {
  const deps = (test.dependencies ?? []).filter((d) => d.get_prereq_command?.trim());
  if (!deps.length) return {};
  const shell = test.dependency_executor_name ?? test.executor?.name;
  if (shell !== "sh" && shell !== "bash") return { note: `Has prerequisites for ${shell ?? "another shell"}, which the lab does not run` };
  const script = deps
    .map((d) => {
      const get = fill(d.get_prereq_command!, test.input_arguments).trim();
      const check = fill(d.prereq_command ?? "", test.input_arguments).trim();
      return check ? `if ! (\n${check}\n) >/dev/null 2>&1; then\n${get}\nfi` : get;
    })
    .join("\n");
  return { prereq: script };
}

export interface AtomicNeeds {
  /** What each dependency asks for, in Atomic Red Team's words */
  needs: string[];
  cleanup: boolean;
}

/** What a test needs before it runs, and whether it can clean up. Undefined when the file does not hold it */
export function atomicNeeds(text: string, guid: string): AtomicNeeds | undefined {
  const test = (yaml.load(text) as AtomicTechnique | undefined)?.atomic_tests?.find((t) => t.auto_generated_guid === guid);
  if (!test) return undefined;
  return {
    needs: (test.dependencies ?? []).map((d) => fill(d.description ?? "", test.input_arguments).trim()).filter(Boolean),
    cleanup: !!test.executor?.cleanup_command?.trim(),
  };
}

export interface AtomicImport {
  scenario: Scenario | null;
  /** Tests left out, each with the reason. */
  skipped: { name: string; reason: string }[];
}

/**
 * The technique's Linux tests with a sh or bash executor, one step each, with
 * their prerequisites. The guest is Alpine: a test that calls a tool it does
 * not have (systemctl, apt) still runs, and the runner reports the tool.
 */
export function atomicToScenario(text: string): AtomicImport {
  const doc = yaml.load(text) as AtomicTechnique;
  if (!doc?.attack_technique || !Array.isArray(doc.atomic_tests)) throw new Error("Not an Atomic Red Team technique file");
  const skipped: AtomicImport["skipped"] = [];
  const steps: ScenarioStep[] = [];
  for (const test of doc.atomic_tests) {
    const shell = test.executor?.name;
    if (!test.supported_platforms?.includes("linux"))
      skipped.push({ name: test.name, reason: `for ${test.supported_platforms?.join(", ") || "another platform"}` });
    else if (shell !== "sh" && shell !== "bash") skipped.push({ name: test.name, reason: `${shell ?? "manual"} executor` });
    else if (!test.executor?.command?.trim()) skipped.push({ name: test.name, reason: "no command" });
    else
      steps.push({
        name: test.name,
        run: fill(test.executor.command, test.input_arguments).trim(),
        shell,
        expect: "fire",
        ...prerequisites(test),
        ...(test.executor.cleanup_command?.trim() ? { cleanup: fill(test.executor.cleanup_command, test.input_arguments).trim() } : {}),
      });
  }
  if (!steps.length) return { scenario: null, skipped };
  return {
    scenario: validateScenario({
      id: `atomic-${doc.attack_technique}`,
      title: doc.display_name,
      attack: doc.attack_technique,
      summary: `Atomic Red Team's Linux tests for ${doc.attack_technique}, with the default arguments.`,
      steps,
      rule: "",
      pack: "sigmahq-linux",
      origin: "atomic",
    }),
    skipped,
  };
}
