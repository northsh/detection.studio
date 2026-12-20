/**
 * Runs the lab scenarios (lab/scenarios/*.yml) in the guest, headless: the
 * same emulator, parsers and evaluator as the /lab page. Exits 1 when a rule
 * does not behave as its scenario says. Needs the VM files (lab/vm/build.sh)
 * and the rsigma WASM build.
 *
 *   bun scripts/lab-run.ts [scenario-id ...] [--boot] [--verbose]
 */
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { V86 } from "v86";
import { evaluate, initSync } from "../src/lib/rsigma-wasm/pkg/rsigma_wasm";
import { LabVm } from "../src/lib/lab/vm.ts";
import { parseScenario, runScenario, scenarioOutcome, type Evaluate } from "../src/lib/lab/scenario.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const args = process.argv.slice(2);
const only = args.filter((a) => !a.startsWith("--"));
const verbose = args.includes("--verbose");

const scenarios = readdirSync(join(root, "lab/scenarios"))
  .filter((f) => f.endsWith(".yml"))
  .sort()
  .map((f) => parseScenario(readFileSync(join(root, "lab/scenarios", f), "utf8")))
  .filter((s) => !only.length || only.includes(s.id));

initSync({ module: readFileSync(join(root, "src/lib/rsigma-wasm/pkg/rsigma_wasm_bg.wasm")) });
const evaluateRule: Evaluate = async (rule, events) => {
  const result = JSON.parse(evaluate(rule, JSON.stringify(events), "[]", "[]")) as { matches?: { index: number }[]; error?: string };
  return { matches: (result.matches ?? []).map((m) => m.index), error: result.error };
};

const vm = new LabVm({
  V86,
  wasm: createRequire(import.meta.url).resolve("v86/build/v86.wasm"),
  base: join(root, "public/lab/vm") + "/",
  restore: !args.includes("--boot"),
});
if (verbose) vm.onTerminal = (byte) => process.stdout.write(String.fromCharCode(byte));

const started = Date.now();
// A restored machine sits at its prompt: an empty command brings up a new one
if (args.includes("--boot")) await vm.prompt();
else await new Promise<void>((resolve) => vm.emulator.add_listener("emulator-ready", () => resolve()));
await vm.run("");
console.log(`Guest ready in ${((Date.now() - started) / 1000).toFixed(1)} s`);

let failed = 0;
for (const scenario of scenarios) {
  const result = await runScenario(scenario, vm, evaluateRule);
  const outcome = scenarioOutcome(result);
  if (!outcome.ok) failed++;
  console.log(`\n${outcome.ok ? "ok  " : "FAIL"} ${scenario.id}: ${outcome.label}`);
  for (const s of result.steps) {
    console.log(
      `     ${s.pass ? "as expected" : "WRONG      "}  ${s.fired ? "fired " : "silent"} (expected ${s.step.expect}), ${s.events.length} events  $ ${s.step.run}`,
    );
    if (verbose) for (const e of s.events) console.log(`        ${s.matched.includes(e) ? "*" : " "} ${JSON.stringify(e.data)}`);
  }
  if (result.error) console.log(`     error: ${result.error}`);
}
console.log(`\n${scenarios.length - failed}/${scenarios.length} scenarios behave as described, ${vm.events().length} events received`);
process.exit(failed ? 1 : 0);
