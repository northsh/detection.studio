/**
 * The lab session: the guest, the tests, their results and the events, shared
 * by the panes of the /lab view through provide/inject.
 */
import { computed, inject, provide, reactive, ref, shallowRef, watch, type InjectionKey } from "vue";
import * as yaml from "js-yaml";
import { RsigmaEvaluator } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import { ATOMIC_ID, atomicToScenario, atomicUrl } from "@/lib/lab/atomic";
import type { LabEvent, LabSource } from "@/lib/lab/ingest";
import { parseRules, type EvaluateRules, type LabRule } from "@/lib/lab/rules";
import { labExport, studioSeed } from "@/lib/lab/export";
import { isMarker, parseScenario, regrade, runScenario, validateScenario, type Scenario, type ScenarioResult } from "@/lib/lab/scenario";
import type { LogStore, QueryResult } from "@/lib/lab/store";
import type { LabVm } from "@/lib/lab/vm";
import { VM_FILES } from "@/lib/lab/vmConfig";

export type GuestStatus = "idle" | "loading" | "ready" | "missing" | "error";
/** Which events the table shows: all of them, the selected test's, or one of its steps'. */
export type EventScope = "all" | "test" | number;

const STORAGE_TESTS = "lab-tests";
const STORAGE_FRESH = "lab-fresh-guest";
export const PACK_ID = "sigmahq-linux";

const builtinFiles = import.meta.glob<string>("../../lab/scenarios/*.yml", { query: "?raw", import: "default", eager: true });
const builtin = (): Scenario[] =>
  Object.keys(builtinFiles)
    .sort()
    .map((file) => ({ ...parseScenario(builtinFiles[file]), origin: "builtin" as const }));

function stored(): Scenario[] {
  try {
    return (JSON.parse(localStorage.getItem(STORAGE_TESTS) ?? "[]") as Partial<Scenario>[]).map(validateScenario);
  } catch {
    return [];
  }
}

/** A test without its rules, as the YAML the definition editor shows. */
export function definitionYaml(test: Scenario): string {
  const { title, attack, summary, setup, steps, gap } = test;
  return yaml.dump({ title, ...(attack ? { attack } : {}), summary, ...(setup?.length ? { setup } : {}), steps, ...(gap ? { gap } : {}) }, { lineWidth: -1 });
}

export function createLab() {
  const base = `${import.meta.env.BASE_URL}lab/`;
  const client = typeof window !== "undefined";

  const status = ref<GuestStatus>("idle");
  const progress = ref("");
  const failure = ref("");

  const tests = ref<Scenario[]>([...builtin(), ...(client ? stored() : [])]);
  const selectedId = ref(tests.value[0]?.id ?? "");
  const selected = computed(() => tests.value.find((t) => t.id === selectedId.value));
  const results = reactive<Record<string, ScenarioResult>>({});
  const selectedResult = computed<ScenarioResult | undefined>(() => results[selectedId.value]);

  const running = ref<{ id: string; step: number } | null>(null);
  const queue = ref<string[]>([]);
  /** Restore the saved state before each test, so one test's accounts and files cannot change the next one's outcome. */
  const freshGuest = ref(client && localStorage.getItem(STORAGE_FRESH) === "1");
  watch(freshGuest, (on) => localStorage.setItem(STORAGE_FRESH, on ? "1" : "0"));

  const events = shallowRef<LabEvent[]>([]);
  /** Event id to the titles of the rules that matched it, over every test's last result. */
  const matched = computed(() => {
    const map = new Map<number, string[]>();
    for (const result of Object.values(results))
      for (const step of result.steps)
        for (const d of step.detections) for (const e of d.events) map.set(e.id, [...new Set([...(map.get(e.id) ?? []), d.rule.title])]);
    return map;
  });
  /** A rule edit is being graded against the recorded events. */
  const regrading = ref(false);
  const scope = ref<EventScope>("all");
  const sourceFilter = ref<LabSource | "all">("all");
  const search = ref("");
  const matchedOnly = ref(false);
  /** Show only the events one rule matched (set from the detections list). */
  const ruleFilter = ref<string | null>(null);
  const selectedEventId = ref<number | null>(null);

  const pack = shallowRef<LabRule[] | null>(null);
  const packError = ref("");

  let vm: LabVm | null = null;
  let store: LogStore | null = null;
  let evaluator: RsigmaEvaluator | null = null;
  let frame = 0;
  let nextEventId = 1;
  /** Events of guests that were reset: the table and the results keep them. */
  let archive: LabEvent[] = [];
  let terminalWrite: (bytes: Uint8Array) => void = () => {};

  watch(
    tests,
    (all) => {
      if (client) localStorage.setItem(STORAGE_TESTS, JSON.stringify(all.filter((t) => t.origin !== "builtin")));
    },
    { deep: true },
  );

  const evaluateRules: EvaluateRules = async (rules, rows) => {
    const result = await evaluator!.evaluate(rules, JSON.stringify(rows));
    return { matches: result.matches.map((m) => ({ index: m.index, titles: m.matched_rules.map((r) => r.rule_title) })), error: result.error };
  };

  async function loadPack(): Promise<LabRule[]> {
    if (pack.value) return pack.value;
    try {
      const response = await fetch(`${base}${PACK_ID}.json`);
      if (!response.ok) throw new Error(`${response.status}`);
      const file = (await response.json()) as { rules: { path: string; yaml: string }[] };
      pack.value = file.rules.flatMap((r) => parseRules(r.yaml, r.path));
    } catch {
      packError.value = "This build has no SigmaHQ rule pack (bun scripts/generate-lab-rules.ts creates it).";
      pack.value = [];
    }
    return pack.value;
  }

  function refreshEvents() {
    frame ||= requestAnimationFrame(() => {
      frame = 0;
      events.value = [...archive, ...(vm?.events() ?? [])];
    });
  }

  async function boot() {
    const [{ V86 }, wasm, { LabVm }] = await Promise.all([import("v86"), import("v86/build/v86.wasm?url"), import("@/lib/lab/vm")]);
    const machine = new LabVm({ V86, wasm: wasm.default, base: `${base}vm/`, restore: true, firstEventId: nextEventId });
    machine.emulator.add_listener("download-progress", (e: { file_name?: string; loaded?: number; total?: number }) => {
      if (e.file_name?.endsWith(VM_FILES.state) && e.total)
        progress.value = `Downloading the machine state, ${((e.loaded ?? 0) / 1e6).toFixed(0)} of ${(e.total / 1e6).toFixed(0)} MB`;
    });
    machine.onEvents = (batch) => {
      store?.insert(batch);
      nextEventId = batch[batch.length - 1].id + 1;
      refreshEvents();
    };
    machine.onTerminal = (byte) => terminalWrite(Uint8Array.of(byte));
    await new Promise<void>((resolve) => machine.emulator.add_listener("emulator-ready", () => resolve()));
    vm = machine;
    // The restored shell sits at its prompt: an empty command prints a new one
    await machine.run("");
  }

  async function start() {
    if (status.value === "loading" || status.value === "ready") return;
    status.value = "loading";
    progress.value = "Loading the emulator";
    try {
      // The VM files are built by lab/vm/build.sh; a checkout without them has nothing to boot
      const probe = await fetch(`${base}vm/${VM_FILES.fs}`, { method: "HEAD" });
      if (!probe.ok) return void (status.value = "missing");
      const [sqlite, { LogStore }] = await Promise.all([import("@sqlite.org/sqlite-wasm"), import("@/lib/lab/store")]);
      evaluator ??= new RsigmaEvaluator();
      store ??= LogStore.open(await sqlite.default());
      await boot();
      status.value = "ready";
    } catch (e) {
      failure.value = e instanceof Error ? e.message : String(e);
      status.value = "error";
    }
  }

  /** Replace the guest with a new one restored from the saved state. Events and results stay. */
  async function restoreGuest() {
    if (vm) {
      archive = [...archive, ...vm.events()];
      vm.destroy();
      vm = null;
    }
    terminalWrite(new TextEncoder().encode("\r\n\x1b[2m[guest restored from the saved state]\x1b[0m\r\n"));
    await boot();
  }

  /** Restore the guest and forget every event and result. */
  async function reset() {
    if (running.value || status.value !== "ready") return;
    status.value = "loading";
    progress.value = "Restoring the saved state";
    archive = [];
    vm?.clear();
    store?.clear();
    events.value = [];
    for (const id of Object.keys(results)) delete results[id];
    selectedEventId.value = null;
    scope.value = "all";
    try {
      await restoreGuest();
      archive = [];
      status.value = "ready";
    } catch (e) {
      failure.value = e instanceof Error ? e.message : String(e);
      status.value = "error";
    }
  }

  async function runOne(id: string) {
    const test = tests.value.find((t) => t.id === id);
    if (!test || !vm) return;
    running.value = { id, step: -1 };
    delete results[id];
    try {
      if (freshGuest.value && (archive.length || vm.events().length)) await restoreGuest();
      const extraRules = test.pack ? await loadPack() : [];
      const result = await runScenario(test, vm!, evaluateRules, { extraRules, onStep: (step) => (running.value = { id, step }) });
      results[id] = result;
      for (const [index, step] of result.steps.entries()) {
        const first = step.window[0]?.id;
        const last = step.window.at(-1)?.id;
        if (first !== undefined && last !== undefined) store?.tag(id, index + 1, first, last);
      }
    } catch (e) {
      results[id] = { scenario: test, steps: [], pass: false, ruleErrors: [], error: e instanceof Error ? e.message : String(e) };
    }
    running.value = null;
  }

  /** Run tests one after another. Tests asked for during a run join the queue. */
  async function run(ids: string[]) {
    if (status.value !== "ready") return;
    const busy = running.value !== null || queue.value.length > 0;
    queue.value = [...queue.value, ...ids.filter((id) => !queue.value.includes(id))];
    if (busy) return;
    while (queue.value.length) {
      const [id, ...rest] = queue.value;
      queue.value = rest;
      await runOne(id);
    }
  }

  function select(id: string) {
    selectedId.value = id;
    ruleFilter.value = null;
    if (scope.value !== "all") scope.value = "test";
  }

  /** A test's events: every step's window. */
  function testEventIds(id: string, step?: number): Set<number> {
    const steps = results[id]?.steps ?? [];
    return new Set((step === undefined ? steps : steps.slice(step, step + 1)).flatMap((s) => s.window.map((e) => e.id)));
  }

  const visibleEvents = computed(() => {
    const within = scope.value === "all" ? null : testEventIds(selectedId.value, scope.value === "test" ? undefined : scope.value);
    const needle = search.value.trim().toLowerCase();
    const rule = ruleFilter.value;
    return events.value.filter((e) => {
      if (isMarker(e)) return false;
      if (within && !within.has(e.id)) return false;
      if (sourceFilter.value !== "all" && e.source !== sourceFilter.value) return false;
      const rules = matched.value.get(e.id);
      if (matchedOnly.value && !rules) return false;
      if (rule && !rules?.includes(rule)) return false;
      return !needle || e.raw.toLowerCase().includes(needle) || JSON.stringify(e.data).toLowerCase().includes(needle);
    });
  });
  const telemetryCount = computed(() => events.value.reduce((n, e) => n + (isMarker(e) ? 0 : 1), 0));
  const selectedEvent = computed(() => (selectedEventId.value === null ? undefined : events.value.find((e) => e.id === selectedEventId.value)));

  let regradeTimer: ReturnType<typeof setTimeout> | undefined;
  /** Grade the test's recorded events with its rules as they are now. The guest does not run again. */
  function regradeSoon(id: string) {
    clearTimeout(regradeTimer);
    regradeTimer = setTimeout(async () => {
      const test = tests.value.find((t) => t.id === id);
      const previous = results[id];
      if (!test || !previous?.steps.length || !evaluator || running.value?.id === id) return;
      regrading.value = true;
      try {
        const next = await regrade(test, previous, evaluateRules, test.pack ? await loadPack() : []);
        // A newer edit or a run may have replaced the result meanwhile
        if (results[id] === previous) results[id] = next;
      } catch (e) {
        // A rule that does not parse yet: keep the recorded events and say why nothing is graded
        if (results[id] === previous)
          results[id] = {
            ...previous,
            steps: previous.steps.map((s) => ({ ...s, detections: [], matched: [], fired: false, pass: null })),
            ruleErrors: [e instanceof Error ? e.message.split("\n")[0] : String(e)],
          };
      }
      regrading.value = false;
    }, 250);
  }

  /**
   * Change the selected test. New rules are graded against the events its last
   * run recorded. New steps make that run stale, so its result is dropped.
   */
  function update(patch: Partial<Scenario>) {
    const test = selected.value;
    if (!test) return;
    Object.assign(test, patch);
    const rulesOnly = Object.keys(patch).every((k) => k === "rule" || k === "pack");
    if (rulesOnly && results[test.id]?.steps.length) regradeSoon(test.id);
    else delete results[test.id];
  }

  /** The tests that have run as files: rules, each step's events and a script that replays them with sigma match. */
  function exportFiles() {
    return labExport(tests.value.flatMap((t) => (results[t.id] ? [results[t.id]] : [])));
  }

  /** The selected test's rules and recorded events as a Studio workspace. */
  function selectedSeed() {
    return selectedResult.value ? studioSeed(selectedResult.value) : null;
  }

  /** Apply the definition editor's YAML to the selected test. Returns the problem, if it does not parse. */
  function applyDefinition(text: string): string | null {
    const test = selected.value;
    if (!test) return null;
    try {
      const doc = yaml.load(text) as Partial<Scenario>;
      const next = validateScenario({ ...doc, id: test.id, rule: test.rule, pack: test.pack, origin: test.origin });
      update({ title: next.title, attack: next.attack, summary: next.summary, setup: next.setup, steps: next.steps, gap: next.gap });
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  }

  function uniqueId(stem: string) {
    let id = stem;
    for (let n = 2; tests.value.some((t) => t.id === id); n++) id = `${stem}-${n}`;
    return id;
  }

  function add(test: Scenario) {
    tests.value = [...tests.value, test];
    select(test.id);
  }

  function create() {
    add(
      validateScenario({
        id: uniqueId("my-test"),
        title: "New test",
        summary: "",
        origin: "custom",
        steps: [{ run: "id", expect: "silent" }],
        rule: "title: New Rule\nstatus: experimental\nlogsource:\n    product: linux\n    category: process_creation\ndetection:\n    selection:\n        CommandLine|contains: 'example'\n    condition: selection\nlevel: medium\n",
      }),
    );
  }

  function duplicate(id: string) {
    const test = tests.value.find((t) => t.id === id);
    if (!test) return;
    add({ ...(JSON.parse(JSON.stringify(test)) as Scenario), id: uniqueId(`${test.id}-copy`), title: `${test.title} (copy)`, origin: "custom" });
  }

  function remove(id: string) {
    const index = tests.value.findIndex((t) => t.id === id);
    if (index < 0 || tests.value[index].origin === "builtin") return;
    tests.value = tests.value.filter((t) => t.id !== id);
    delete results[id];
    if (selectedId.value === id) select(tests.value[Math.max(0, index - 1)]?.id ?? "");
  }

  /** Fetch a technique from the Atomic Red Team repository and add its Linux tests. Returns the tests left out. */
  async function importAtomic(technique: string): Promise<{ name: string; reason: string }[]> {
    const id = technique.trim().toUpperCase();
    if (!ATOMIC_ID.test(id)) throw new Error("A technique ID looks like T1053.003");
    const response = await fetch(atomicUrl(id));
    if (response.status === 404) throw new Error(`Atomic Red Team has no tests for ${id}`);
    if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
    const { scenario, skipped } = atomicToScenario(await response.text());
    if (!scenario) throw new Error(`${id} has no Linux test with a sh or bash executor`);
    const existing = tests.value.findIndex((t) => t.id === scenario.id);
    if (existing >= 0) {
      tests.value = tests.value.map((t, i) => (i === existing ? scenario : t));
      delete results[scenario.id];
      select(scenario.id);
    } else add(scenario);
    return skipped;
  }

  function query(sql: string): QueryResult {
    if (!store) throw new Error("The guest is not running");
    return store.query(sql);
  }

  /** The terminal pane hands over its writer and gets back the function that types into the guest. */
  function attachTerminal(write: (bytes: Uint8Array) => void): (data: string) => void {
    terminalWrite = write;
    return (data) => vm?.type(data);
  }

  function dispose() {
    cancelAnimationFrame(frame);
    vm?.destroy();
    vm = null;
    store?.close();
    store = null;
    evaluator?.dispose();
    evaluator = null;
  }

  return {
    status,
    progress,
    failure,
    tests,
    selectedId,
    selected,
    results,
    selectedResult,
    running,
    queue,
    freshGuest,
    events,
    matched,
    regrading,
    exportFiles,
    selectedSeed,
    scope,
    sourceFilter,
    search,
    matchedOnly,
    ruleFilter,
    selectedEventId,
    selectedEvent,
    visibleEvents,
    telemetryCount,
    pack,
    packError,
    start,
    reset,
    run,
    select,
    update,
    applyDefinition,
    create,
    duplicate,
    remove,
    importAtomic,
    loadPack,
    query,
    attachTerminal,
    dispose,
  };
}

export type Lab = ReturnType<typeof createLab>;
const KEY: InjectionKey<Lab> = Symbol("lab");

export function provideLab(): Lab {
  const lab = createLab();
  provide(KEY, lab);
  return lab;
}

export function useLab(): Lab {
  const lab = inject(KEY);
  if (!lab) throw new Error("useLab() outside the lab view");
  return lab;
}

/** How a test's last run went, for the list and the header. */
export function verdict(result: ScenarioResult | undefined): { text: string; tone: "wrong" | "ok" | "none" } {
  if (!result) return { text: "", tone: "none" };
  if (result.error) return { text: "Error", tone: "wrong" };
  const graded = result.steps.filter((s) => s.pass !== null);
  const wrong = graded.filter((s) => !s.pass).length;
  if (wrong) return { text: `${wrong} of ${graded.length} wrong`, tone: "wrong" };
  if (!graded.length) return { text: `${result.steps.filter((s) => s.fired).length} of ${result.steps.length} detected`, tone: "ok" };
  return { text: "As expected", tone: "ok" };
}
