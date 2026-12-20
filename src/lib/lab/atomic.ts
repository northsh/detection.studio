/** Atomic Red Team techniques (redcanaryco/atomic-red-team, atomics/<id>/<id>.yaml) as lab tests. */
import * as yaml from "js-yaml";
import { validateScenario, type Scenario, type ScenarioStep } from "./scenario";

interface AtomicTest {
  name: string;
  auto_generated_guid?: string;
  description?: string;
  supported_platforms?: string[];
  input_arguments?: Record<string, { default?: unknown }>;
  dependencies?: unknown[];
  executor?: { name?: string; command?: string; cleanup_command?: string; elevation_required?: boolean };
}

interface AtomicTechnique {
  attack_technique: string;
  display_name: string;
  atomic_tests?: AtomicTest[];
}

export const ATOMIC_ID = /^T\d{4}(\.\d{3})?$/;

export const atomicUrl = (id: string) => `https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/${id}/${id}.yaml`;

/** Replace #{name} with the argument's default. PathToAtomicsFolder has no meaning in the guest and is left for the reader to see. */
function fill(text: string, args: AtomicTest["input_arguments"]): string {
  return text.replace(/#\{([^}]+)\}/g, (whole, name: string) => (args?.[name]?.default !== undefined ? String(args[name].default) : whole));
}

export interface AtomicImport {
  scenario: Scenario | null;
  /** Tests left out, each with the reason. */
  skipped: { name: string; reason: string }[];
}

/**
 * The technique's Linux tests with a sh or bash executor, one step each. The
 * guest has no network and a small Alpine userland, so a test that downloads
 * a tool or needs a package still runs and logs what it can.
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
        ...(test.dependencies?.length ? { note: "Has prerequisites, which the lab does not install" } : {}),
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
