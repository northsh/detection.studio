/**
 * Runs lab tests in the guest, headless: the same emulator, parsers and
 * evaluator as the /lab page. Exits 1 when a rule does not behave as its
 * scenario says. Needs the VM files (lab/vm/build.sh) and the rsigma WASM build.
 *
 *   bun scripts/lab-run.ts [scenario-id ...]      the scenarios in lab/scenarios
 *   bun scripts/lab-run.ts --atomic T1053.003     an Atomic Red Team technique, against the SigmaHQ Linux rules
 *   --pack     also evaluate the SigmaHQ Linux rules (public/lab/sigmahq-linux.json)
 *   --boot     boot the guest instead of restoring the saved state
 *   --verbose  print the terminal and each step's events
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { V86 } from "v86";
import { correlate, evaluate, initSync } from "../src/lib/rsigma-wasm/pkg/rsigma_wasm";
import { atomicToScenario, atomicUrl } from "../src/lib/lab/atomic.ts";
import { labExport } from "../src/lib/lab/export.ts";
import { parseRules, type CorrelateRules, type EvaluateRules, type LabRule } from "../src/lib/lab/rules.ts";
import { parseScenario, runScenario, scenarioOutcome, type Scenario, type ScenarioResult } from "../src/lib/lab/scenario.ts";
import { LabVm } from "../src/lib/lab/vm.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const args = process.argv.slice(2);
const flag = (name: string) => args.includes(name);
const atomics = args.flatMap((a, i) => (a === "--atomic" && args[i + 1] ? [args[i + 1]] : []));
const valued = (name: string) => args.flatMap((a, i) => (a === name && args[i + 1] ? [args[i + 1]] : []));
const exportTo = valued("--export")[0];
const only = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--atomic" && args[i - 1] !== "--export");
const verbose = flag("--verbose");

let scenarios: Scenario[] = [];
if (atomics.length) {
  for (const id of atomics) {
    const response = await fetch(atomicUrl(id));
    if (!response.ok) throw new Error(`${id}: ${response.status} from the Atomic Red Team repository`);
    const { scenario, skipped } = atomicToScenario(await response.text());
    for (const s of skipped) console.log(`skipped ${id} "${s.name}": ${s.reason}`);
    if (scenario) scenarios.push(scenario);
  }
} else {
  scenarios = readdirSync(join(root, "lab/scenarios"))
    .filter((f) => f.endsWith(".yml"))
    .sort()
    .map((f) => parseScenario(readFileSync(join(root, "lab/scenarios", f), "utf8")))
    .filter((s) => !only.length || only.includes(s.id));
}

const packFile = join(root, "public/lab/sigmahq-linux.json");
let pack: LabRule[] = [];
if (flag("--pack") || atomics.length) {
  if (!existsSync(packFile)) throw new Error("No rule pack: run bun scripts/generate-lab-rules.ts");
  pack = (JSON.parse(readFileSync(packFile, "utf8")) as { rules: { path: string; yaml: string }[] }).rules.flatMap((r) => parseRules(r.yaml, r.path));
}

initSync({ module: readFileSync(join(root, "src/lib/rsigma-wasm/pkg/rsigma_wasm_bg.wasm")) });
const evaluateRules: EvaluateRules = async (rules, events) => {
  const result = JSON.parse(evaluate(rules, JSON.stringify(events), "[]", "[]")) as {
    matches?: { index: number; matched_rules: { rule_title: string }[] }[];
    error?: string;
  };
  return { matches: (result.matches ?? []).map((m) => ({ index: m.index, titles: m.matched_rules.map((r) => r.rule_title) })), error: result.error };
};

const correlateRules: CorrelateRules = async (rules, events) => {
  const result = JSON.parse(correlate(rules, JSON.stringify(events), "[]", "[]", "")) as {
    correlations?: { index: number; rule_title: string }[];
    error?: string;
  };
  return { fired: (result.correlations ?? []).map((c) => ({ index: c.index, title: c.rule_title })), error: result.error ?? undefined };
};

const vm = new LabVm({
  V86,
  wasm: createRequire(import.meta.url).resolve("v86/build/v86.wasm"),
  base: join(root, "public/lab/vm") + "/",
  restore: !flag("--boot"),
});
if (verbose) vm.onTerminal = (byte) => process.stdout.write(String.fromCharCode(byte));

const started = Date.now();
// A restored machine sits at its prompt: an empty command brings up a new one
if (flag("--boot")) await vm.prompt();
else await new Promise<void>((resolve) => vm.emulator.add_listener("emulator-ready", () => resolve()));
await vm.run("");
console.log(`Guest ready in ${((Date.now() - started) / 1000).toFixed(1)} s`);

let failed = 0;
const results: ScenarioResult[] = [];
for (const scenario of scenarios) {
  const result = await runScenario(scenario, vm, evaluateRules, { correlate: correlateRules, extraRules: scenario.pack || flag("--pack") ? pack : [] });
  results.push(result);
  const outcome = scenarioOutcome(result);
  // An imported atomic has no curated expectation: its misses are findings, not failures
  const ok = outcome.ok || scenario.origin === "atomic";
  if (!ok) failed++;
  console.log(`\n${ok ? "ok  " : "FAIL"} ${scenario.id}: ${outcome.label}`);
  for (const s of result.steps) {
    const verdict = s.missing && !s.fired ? "did not run" : s.pass === null ? "observed   " : s.pass ? "as expected" : "WRONG      ";
    const label = (s.step.name ?? s.step.run).split("\n")[0];
    console.log(
      `     ${verdict}  ${s.fired ? "fired " : "silent"}${s.step.expect ? ` (expected ${s.step.expect})` : ""}, ${s.window.length} events  ${s.step.name ? "" : "$ "}${label}`,
    );
    if (s.missing) console.log(`                    the guest has no ${s.missing.join(", ")}`);
    for (const d of s.detections) console.log(`                    ${d.rule.level ?? "-"}: ${d.rule.title} (${d.events.length})`);
    if (verbose) for (const e of s.window) console.log(`        ${s.matched.includes(e) ? "*" : " "} ${e.source} ${JSON.stringify(e.data).slice(0, 300)}`);
  }
  for (const e of result.ruleErrors) console.log(`     rule error: ${e.slice(0, 200)}`);
  if (result.error) console.log(`     error: ${result.error}`);
}
console.log(`\n${scenarios.length - failed}/${scenarios.length} tests behave as described, ${vm.events().length} events received`);
if (exportTo) {
  // The same files the page's Export button downloads: rules, events per step and check.sh for sigma match
  for (const file of labExport(results)) {
    mkdirSync(dirname(join(exportTo, file.path)), { recursive: true });
    writeFileSync(join(exportTo, file.path), file.content);
  }
  console.log(`Exported to ${exportTo}`);
}
process.exit(failed ? 1 : 0);
