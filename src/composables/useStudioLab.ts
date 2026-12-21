/**
 * The Studio's lab: one Linux guest per page, started on demand, that runs a
 * workspace's test files and grades each step with the workspace's rules.
 * A module singleton, as the guest outlives the panes that show it.
 */
import { versioned } from "@/lib/versioned";
import { captureException } from "@sentry/vue";
import { computed, reactive, ref, shallowRef } from "vue";
import { ATOMIC_ID, atomicToScenario, atomicUrl } from "@/lib/lab/atomic";
import { labExport, type ExportFile } from "@/lib/lab/export";
import { parseVm, scenarioFiles, testScenario, type VmDefinition } from "@/lib/lab/files";
import type { LabEvent } from "@/lib/lab/ingest";
import { parseRules, type CorrelateRules, type EvaluateRules, type LabRule } from "@/lib/lab/rules";
import { isMarker, parseScenario, regrade, runScenario, type Scenario, type ScenarioResult } from "@/lib/lab/scenario";
import type { LabVm } from "@/lib/lab/vm";
import { VM_FILES } from "@/lib/lab/vmConfig";
import { RsigmaEvaluator } from "@/lib/rsigma-wasm/rsigmaEvaluator";

export type GuestStatus = "idle" | "loading" | "ready" | "missing" | "error";

const PACK_ID = "sigmahq-linux";
const STORAGE_PACK = "lab-sigmahq-pack";

const builtinFiles = import.meta.glob<string>("../../lab/scenarios/*.yml", { query: "?raw", import: "default", eager: true });
/** The scenarios that ship with the Studio, each as a test file and its rule files. */
export const LAB_EXAMPLES: { id: string; title: string; attack?: string; scenario: Scenario }[] = Object.keys(builtinFiles)
  .sort()
  .map((file) => {
    const scenario = parseScenario(builtinFiles[file]);
    return { id: scenario.id, title: scenario.title, attack: scenario.attack, scenario };
  });

/** A guest or grading failure goes to the console and to Sentry with its stack: the panel shows the message alone. */
function report(e: unknown) {
  console.error(e);
  captureException(e, { tags: { area: "lab" } });
}

const client = typeof window !== "undefined";
const base = `${import.meta.env.BASE_URL}lab/`;

const status = ref<GuestStatus>("idle");
const progress = ref("");
const failure = ref("");
/** The test file that is running and its step (-1 while its setup runs). */
const running = ref<{ fileId: string; step: number } | null>(null);
/** Each test file's last run, by file id. */
const results = reactive<Record<string, ScenarioResult>>({});
/** Why a test file could not run or be graded, by file id. */
const problems = reactive<Record<string, string>>({});
/** Whether the guest has a network (its VM file asked for one). */
const networked = ref(false);

/** Grade with SigmaHQ's Linux rules as well as the workspace's. */
const usePack = ref(client && localStorage.getItem(STORAGE_PACK) === "1");
const pack = shallowRef<LabRule[] | null>(null);
const packError = ref("");

let vm: LabVm | null = null;
let evaluator: RsigmaEvaluator | null = null;
let nextEventId = 1;
let definition: VmDefinition | null = null;
let terminalWrite: (bytes: Uint8Array) => void = () => {};
/** Terminal output from before a terminal was attached, so a pane opened later still shows the boot. */
let backlog: number[] = [];

const evaluateRules: EvaluateRules = async (rules, rows) => {
  const result = await evaluator!.evaluate(rules, JSON.stringify(rows));
  return { matches: result.matches.map((m) => ({ index: m.index, titles: m.matched_rules.map((r) => r.rule_title) })), error: result.error };
};

const correlateRules: CorrelateRules = async (rules, rows) => {
  const result = await evaluator!.correlate(rules, JSON.stringify(rows));
  return { fired: result.correlations.map((c) => ({ index: c.index, title: c.rule_title })), error: result.error };
};

async function loadPack(): Promise<LabRule[]> {
  if (pack.value) return pack.value;
  try {
    const response = await fetch(versioned(`${base}${PACK_ID}.json`));
    if (!response.ok) throw new Error(`${response.status}`);
    const file = (await response.json()) as { rules: { path: string; yaml: string }[] };
    pack.value = file.rules.flatMap((r) => parseRules(r.yaml, r.path));
  } catch {
    packError.value = "This build has no SigmaHQ rule pack.";
    pack.value = [];
  }
  return pack.value;
}

function setPack(on: boolean) {
  usePack.value = on;
  if (client) localStorage.setItem(STORAGE_PACK, on ? "1" : "0");
  if (on) void loadPack();
}

const say = (text: string) => terminalWrite(new TextEncoder().encode(`\r\n\x1b[2m[${text}]\x1b[0m\r\n`));

/** Lay the VM file over the restored image: its files, the network if asked for, then its setup commands. */
async function provision(machine: LabVm, def: VmDefinition) {
  for (const [path, content] of Object.entries(def.files)) await machine.writeFile(path, content);
  networked.value = def.network;
  if (def.network) await machine.run("ip link set eth0 up && udhcpc -i eth0 -q -n -t 5 >/dev/null 2>&1", true);
  for (const command of def.setup) await machine.run(command);
}

async function boot(def: VmDefinition) {
  const [{ V86 }, wasm, { LabVm }] = await Promise.all([import("v86"), import("v86/build/v86.wasm?url"), import("@/lib/lab/vm")]);
  const machine = new LabVm({ V86, wasm: wasm.default, base: `${base}vm/`, restore: true, firstEventId: nextEventId, rev: __LAB_VM_REV__ });
  machine.emulator.add_listener("download-progress", (e: { file_name?: string; loaded?: number; total?: number }) => {
    if (e.file_name?.includes(VM_FILES.state) && e.total)
      progress.value = `Downloading the machine state, ${((e.loaded ?? 0) / 1e6).toFixed(0)} of ${(e.total / 1e6).toFixed(0)} MB`;
  });
  machine.onEvents = (batch) => (nextEventId = batch[batch.length - 1].id + 1);
  machine.onTerminal = (byte) => {
    if (backlog.length < 200_000) backlog.push(byte);
    terminalWrite(Uint8Array.of(byte));
  };
  await new Promise<void>((resolve) => machine.emulator.add_listener("emulator-ready", () => resolve()));
  vm = machine;
  // The restored shell sits at its prompt: an empty command prints a new one
  await machine.run("");
  await provision(machine, def);
  definition = def;
}

/** Start the guest, or do nothing when it runs already. `vmFile` is the workspace's VM file, if it has one. */
async function start(vmFile?: string) {
  if (status.value === "loading" || status.value === "ready") return;
  status.value = "loading";
  progress.value = "Loading the emulator";
  failure.value = "";
  try {
    const def = parseVm(vmFile ?? "");
    // The VM files are built by lab/vm/build.sh; a checkout without them has nothing to boot
    const probe = await fetch(`${base}vm/${VM_FILES.fs}`, { method: "HEAD" });
    if (!probe.ok) return void (status.value = "missing");
    evaluator ??= new RsigmaEvaluator();
    await boot(def);
    status.value = "ready";
  } catch (e) {
    report(e);
    failure.value = e instanceof Error ? e.message : String(e);
    status.value = "error";
  }
}

/** Replace the guest with a new one from the saved state and the VM file as it is now. Results stay. */
async function restart(vmFile?: string) {
  if (running.value || status.value === "loading") return;
  if (status.value !== "ready") return start(vmFile);
  status.value = "loading";
  progress.value = "Restoring the saved state";
  try {
    const def = parseVm(vmFile ?? "");
    vm?.destroy();
    vm = null;
    say("guest restored from the saved state");
    await boot(def);
    status.value = "ready";
  } catch (e) {
    report(e);
    failure.value = e instanceof Error ? e.message : String(e);
    status.value = "error";
  }
}

export interface TestFile {
  id: string;
  name: string;
  content: string;
}

/** Run a test file in the guest and grade it with `rules` (the workspace's rule files as multi-document YAML). */
async function run(file: TestFile, rules: string, vmFile?: string): Promise<ScenarioResult | null> {
  if (running.value) return null;
  delete problems[file.id];
  let scenario: Scenario;
  try {
    scenario = testScenario(file.name, file.content, rules);
  } catch (e) {
    problems[file.id] = e instanceof Error ? e.message.split("\n")[0] : String(e);
    return null;
  }
  running.value = { fileId: file.id, step: -1 };
  try {
    if (status.value !== "ready") await start(vmFile);
    if (status.value !== "ready" || !vm) return null;
    delete results[file.id];
    const extraRules = usePack.value ? await loadPack() : [];
    const result = await runScenario(scenario, vm, evaluateRules, {
      extraRules,
      correlate: correlateRules,
      onStep: (step) => (running.value = { fileId: file.id, step }),
    });
    results[file.id] = result;
    return result;
  } catch (e) {
    report(e);
    problems[file.id] = e instanceof Error ? e.message : String(e);
    return null;
  } finally {
    running.value = null;
  }
}

let regradeTimer: ReturnType<typeof setTimeout> | undefined;
/** Grade every finished test again with the rules as they are now. The guest does not run. */
function regradeSoon(files: TestFile[], rules: string) {
  clearTimeout(regradeTimer);
  regradeTimer = setTimeout(async () => {
    if (!evaluator) return;
    for (const file of files) {
      const previous = results[file.id];
      if (!previous?.steps.length || running.value?.fileId === file.id) continue;
      try {
        const scenario = testScenario(file.name, file.content, rules);
        const next = await regrade(scenario, previous, evaluateRules, usePack.value ? await loadPack() : [], correlateRules);
        if (results[file.id] === previous) results[file.id] = next;
        delete problems[file.id];
      } catch (e) {
        problems[file.id] = e instanceof Error ? e.message.split("\n")[0] : String(e);
      }
    }
  }, 300);
}

/** The events a test recorded, as NDJSON for the Studio's sample data: each event's fields plus the step and source it came from. */
function sampleData(result: ScenarioResult): string {
  return result.steps
    .flatMap((step, index) =>
      step.window
        .filter((e: LabEvent) => !isMarker(e))
        .map((e) => JSON.stringify({ lab_step: index + 1, lab_source: e.source, "@timestamp": e.time, ...e.data })),
    )
    .join("\n");
}

/** Fetch a technique from the Atomic Red Team repository as a test file. */
async function fetchAtomic(technique: string): Promise<{ name: string; content: string; skipped: { name: string; reason: string }[] }> {
  const id = technique.trim().toUpperCase();
  if (!ATOMIC_ID.test(id)) throw new Error("A technique ID looks like T1053.003");
  const response = await fetch(atomicUrl(id));
  if (response.status === 404) throw new Error(`Atomic Red Team has no tests for ${id}`);
  if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
  const { scenario, skipped } = atomicToScenario(await response.text());
  if (!scenario) throw new Error(`${id} has no Linux test with a sh or bash executor`);
  return { ...scenarioFiles(scenario).test, skipped };
}

/** Rules, events per step and check.sh for the given test files' last runs (see labExport). */
function exportFiles(fileIds: string[]): ExportFile[] {
  return labExport(
    fileIds.flatMap((id) => (results[id] ? [results[id]] : [])),
    { sharedRules: true },
  );
}

/** A terminal pane hands over its writer, gets the output so far, and the function that types into the guest. */
function attachTerminal(write: (bytes: Uint8Array) => void): (data: string) => void {
  terminalWrite = write;
  if (backlog.length) write(Uint8Array.from(backlog));
  return (data) => vm?.type(data);
}

const lab = {
  status,
  progress,
  failure,
  running,
  results,
  problems,
  networked,
  usePack,
  pack,
  packError,
  /** The VM file the running guest was provisioned from differs from this one. */
  stale: (vmFile?: string) => {
    if (status.value !== "ready" || !definition) return false;
    try {
      return JSON.stringify(parseVm(vmFile ?? "")) !== JSON.stringify(definition);
    } catch {
      return true;
    }
  },
  busy: computed(() => running.value !== null || status.value === "loading"),
  start,
  restart,
  run,
  regradeSoon,
  sampleData,
  fetchAtomic,
  exportFiles,
  setPack,
  attachTerminal,
  detachTerminal: () => (terminalWrite = () => {}),
};

/** The lab's export files for a workspace's test files that have run. */
export function labFiles(files: { id: string; type: string }[]): ExportFile[] {
  return exportFiles(files.filter((f) => f.type === "test").map((f) => f.id));
}

export type StudioLab = typeof lab;
export function useStudioLab(): StudioLab {
  return lab;
}

/** How a test's last run went, in a few words. */
export function verdict(result: ScenarioResult | undefined): { text: string; wrong: boolean } {
  if (!result) return { text: "", wrong: false };
  if (result.error) return { text: result.error, wrong: true };
  const graded = result.steps.filter((s) => s.pass !== null);
  const wrong = graded.filter((s) => !s.pass).length;
  if (wrong) return { text: `${wrong} of ${graded.length} steps wrong`, wrong: true };
  if (!graded.length) return { text: `${result.steps.filter((s) => s.fired).length} of ${result.steps.length} steps detected`, wrong: false };
  return { text: `${graded.length} of ${graded.length} steps as expected`, wrong: false };
}
