<script lang="ts" setup>
/**
 * The lab: a Linux guest running in the browser (v86), its syslog and audit
 * records parsed into an SQLite store, and Sigma rules graded against the
 * events each scenario's commands produce.
 */
import { computed, nextTick, onBeforeUnmount, reactive, ref, shallowRef } from "vue";
import { useHead } from "@unhead/vue";
import { CircleAlert, Play, RotateCcw } from "lucide-vue-next";
import "@xterm/xterm/css/xterm.css";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { RsigmaEvaluator } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import type { LabEvent, LabSource } from "@/lib/lab/ingest";
import { isMarker, parseScenario, runScenario, type Evaluate, type ScenarioResult } from "@/lib/lab/scenario";
import type { LabVm } from "@/lib/lab/vm";
import type { LogStore, QueryResult } from "@/lib/lab/store";
import { VM_FILES } from "@/lib/lab/vmConfig";

useHead({
  title: "Lab | detection.studio",
  meta: [{ name: "description", content: "Run attack commands in a Linux guest in the browser and grade Sigma rules against its syslog and audit records." }],
});

const scenarioFiles = import.meta.glob<string>("../../lab/scenarios/*.yml", { query: "?raw", import: "default", eager: true });
const scenarios = Object.keys(scenarioFiles)
  .sort()
  .map((file) => parseScenario(scenarioFiles[file]));

/** Each scenario's rule, editable on the page. */
const rules = reactive<Record<string, string>>(Object.fromEntries(scenarios.map((s) => [s.id, s.rule])));
const results = reactive<Record<string, ScenarioResult>>({});
const selectedId = ref(scenarios[0]?.id ?? "");
const selected = computed(() => scenarios.find((s) => s.id === selectedId.value));
const selectedResult = computed(() => results[selectedId.value]);

type Status = "idle" | "loading" | "ready" | "missing" | "error";
const status = ref<Status>("idle");
const progress = ref("");
const failure = ref("");
const running = ref<string | null>(null);
const runningStep = ref(-1);

const terminalEl = ref<HTMLElement>();
const events = shallowRef<LabEvent[]>([]);
const matchedIds = shallowRef(new Set<number>());
const sourceFilter = ref<LabSource | "all">("all");
const SOURCES: { id: LabSource | "all"; label: string }[] = [
  { id: "all", label: "All" },
  { id: "syslog", label: "syslog" },
  { id: "auditd", label: "auditd" },
  { id: "process_creation", label: "process_creation" },
];

let vm: LabVm | null = null;
let store: LogStore | null = null;
let evaluator: RsigmaEvaluator | null = null;
let disposeTerminal = () => {};
let frame = 0;

const base = `${import.meta.env.BASE_URL}lab/vm/`;

/** The newest events first, without the runner's own markers. */
const shownEvents = computed(() =>
  events.value
    .filter((e) => !isMarker(e) && (sourceFilter.value === "all" || e.source === sourceFilter.value))
    .slice(-300)
    .reverse(),
);

function summary(e: LabEvent): string {
  if (e.source === "syslog") return `${e.app}: ${e.data.message}`;
  if (e.source === "process_creation") return `${e.data.Image}  ${e.data.CommandLine}`;
  return e.raw;
}

const clock = (time: string) => time.slice(11, 19);

const evaluate: Evaluate = async (rule, rows) => {
  const result = await evaluator!.evaluate(rule, JSON.stringify(rows));
  return { matches: result.matches.map((m) => m.index), error: result.error };
};

async function start() {
  status.value = "loading";
  progress.value = "Loading the emulator";
  try {
    // The VM files are built by lab/vm/build.sh; a checkout without them has nothing to boot
    const probe = await fetch(base + VM_FILES.fs, { method: "HEAD" });
    if (!probe.ok) {
      status.value = "missing";
      return;
    }
    const [{ V86 }, wasm, sqlite, { Terminal }, { FitAddon }, { LabVm }, { LogStore }] = await Promise.all([
      import("v86"),
      import("v86/build/v86.wasm?url"),
      import("@sqlite.org/sqlite-wasm"),
      import("@xterm/xterm"),
      import("@xterm/addon-fit"),
      import("@/lib/lab/vm"),
      import("@/lib/lab/store"),
    ]);
    evaluator ??= new RsigmaEvaluator();
    store = LogStore.open(await sqlite.default());

    const machine = new LabVm({ V86, wasm: wasm.default, base, restore: true });
    vm = machine;
    machine.emulator.add_listener("download-progress", (e: { file_name?: string; loaded?: number; total?: number }) => {
      if (e.file_name?.endsWith(VM_FILES.state) && e.total)
        progress.value = `Downloading the machine state, ${(e.loaded! / 1e6).toFixed(0)} of ${(e.total / 1e6).toFixed(0)} MB`;
    });
    machine.onEvents = (batch) => {
      store?.insert(batch);
      // One list update per frame, however fast the guest logs
      frame ||= requestAnimationFrame(() => {
        frame = 0;
        events.value = [...machine.events()];
      });
    };
    await new Promise<void>((resolve) => machine.emulator.add_listener("emulator-ready", () => resolve()));

    status.value = "ready";
    await nextTick();
    const terminal = new Terminal({ fontSize: 13, convertEol: true, cursorBlink: true, theme: { background: "#0b0d10" } });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(terminalEl.value!);
    fit.fit();
    const resize = new ResizeObserver(() => fit.fit());
    resize.observe(terminalEl.value!);
    terminal.onData((data) => machine.type(data));
    machine.onTerminal = (byte) => terminal.write(Uint8Array.of(byte));
    disposeTerminal = () => {
      resize.disconnect();
      terminal.dispose();
    };
    // The restored shell sits at its prompt: an empty command prints a new one
    await machine.run("");
  } catch (e) {
    failure.value = e instanceof Error ? e.message : String(e);
    status.value = "error";
  }
}

function stop() {
  cancelAnimationFrame(frame);
  frame = 0;
  disposeTerminal();
  disposeTerminal = () => {};
  vm?.destroy();
  vm = null;
  store?.close();
  store = null;
}

/** Throw the guest away and restore the saved state: accounts and files the scenarios made are gone. */
async function reset() {
  stop();
  events.value = [];
  matchedIds.value = new Set();
  for (const id of Object.keys(results)) delete results[id];
  queryResult.value = null;
  await start();
}

async function run(id: string) {
  const scenario = scenarios.find((s) => s.id === id);
  if (!scenario || !vm || running.value) return;
  running.value = id;
  runningStep.value = -1;
  selectedId.value = id;
  delete results[id];
  const result = await runScenario({ ...scenario, rule: rules[id] }, vm, evaluate, (index) => (runningStep.value = index));
  results[id] = result;
  matchedIds.value = new Set([...matchedIds.value, ...result.steps.flatMap((s) => s.matched.map((e) => e.id))]);
  running.value = null;
}

async function runAll() {
  for (const scenario of scenarios) await run(scenario.id);
}

function verdict(id: string): { text: string; wrong: boolean } | null {
  const result = results[id];
  if (!result) return null;
  if (result.error) return { text: "Error", wrong: true };
  const wrong = result.steps.filter((s) => !s.pass).length;
  return wrong ? { text: `${wrong} of ${result.steps.length} steps wrong`, wrong: true } : { text: "As expected", wrong: false };
}

const passed = computed(() => Object.values(results).filter((r) => r.pass).length);

// SQL over the store
const QUERIES = [
  { label: "Programs run", sql: "SELECT time, User, Image, CommandLine, ParentCommandLine\nFROM process_creation\nORDER BY id DESC\nLIMIT 25" },
  { label: "Events per source", sql: "SELECT source, app, count(*) AS events\nFROM events\nGROUP BY source, app\nORDER BY events DESC" },
  { label: "Auth messages", sql: "SELECT time, program, message\nFROM syslog\nWHERE facility IN ('auth', 'authpriv')\nORDER BY id DESC\nLIMIT 25" },
  {
    label: "Files touched under an audit watch",
    sql: "SELECT time, name, raw\nFROM auditd\nWHERE type = 'PATH' AND name LIKE '/etc/%'\nORDER BY id DESC\nLIMIT 25",
  },
];
const sql = ref(QUERIES[0].sql);
const queryResult = ref<QueryResult | null>(null);
const queryError = ref("");

function runQuery() {
  queryError.value = "";
  try {
    queryResult.value = store!.query(sql.value);
  } catch (e) {
    queryResult.value = null;
    queryError.value = e instanceof Error ? e.message : String(e);
  }
}

onBeforeUnmount(() => {
  stop();
  evaluator?.dispose();
});
</script>

<template>
  <div class="flex h-screen w-full max-w-full flex-col overflow-clip">
    <header class="flex h-14 shrink-0 items-center gap-2 px-4">
      <SidebarTrigger />
      <Separator class="h-4!" orientation="vertical" />
      <span class="text-sm font-semibold">Lab</span>
      <span class="hidden text-sm text-muted-foreground md:inline">Proof of concept</span>
      <div class="ml-auto flex items-center gap-2">
        <span v-if="status === 'ready'" class="hidden text-sm text-muted-foreground tabular-nums sm:inline">
          {{ events.length }} events<template v-if="Object.keys(results).length"
            >, {{ passed }} of {{ Object.keys(results).length }} scenarios as expected</template
          >
        </span>
        <Button v-if="status === 'ready'" size="sm" variant="outline" :disabled="!!running" @click="reset"><RotateCcw class="size-3.5" /> Reset guest</Button>
        <Button v-if="status === 'ready'" size="sm" :disabled="!!running" data-test-id="lab-run-all" @click="runAll"
          ><Play class="size-3.5" /> Run scenarios</Button
        >
      </div>
    </header>

    <!-- Before the guest runs -->
    <div v-if="status !== 'ready'" class="flex-1 overflow-y-auto px-4 py-10">
      <div class="mx-auto max-w-2xl space-y-4">
        <h1 class="text-2xl font-semibold">Test Sigma rules against a running Linux machine</h1>
        <p class="text-muted-foreground">
          The lab boots 32-bit Alpine Linux in your browser with the v86 emulator. rsyslog forwards syslog and the kernel audit log out of the guest's second
          serial port. The page parses each line, stores it in SQLite, and grades a Sigma rule on the events each attack command produced.
        </p>
        <ol class="list-decimal space-y-1 pl-5 text-sm text-muted-foreground">
          <li>A scenario types its commands at the guest's root shell.</li>
          <li>sshd, useradd and auditd log what happened, as they would on a server.</li>
          <li>The rule is evaluated on those events. A step is wrong when the rule stays silent on an attack or fires on the harmless command.</li>
        </ol>
        <div class="flex items-center gap-3 pt-2">
          <Button :disabled="status === 'loading'" data-test-id="lab-start" @click="start"><Play class="size-4" /> Start the guest</Button>
          <span v-if="status === 'idle'" class="text-sm text-muted-foreground">About 30 MB, restored from a saved state</span>
          <span v-else-if="status === 'loading'" class="text-sm text-muted-foreground">{{ progress }}</span>
        </div>
        <p v-if="status === 'missing'" class="flex items-start gap-2 text-sm text-destructive">
          <CircleAlert class="mt-0.5 size-4 shrink-0" />
          <span>This build has no guest image. Run <code>lab/vm/build.sh</code> (Docker, Python 3 and Bun) to create <code>public/lab/vm</code>.</span>
        </p>
        <p v-if="status === 'error'" class="flex items-start gap-2 text-sm text-destructive"><CircleAlert class="mt-0.5 size-4 shrink-0" /> {{ failure }}</p>
      </div>
    </div>

    <div
      v-else
      class="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-y-auto px-4 pb-4 lg:grid-cols-[minmax(20rem,26rem)_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)] lg:overflow-clip"
    >
      <!-- Scenarios and the rule under test -->
      <section class="flex min-h-0 flex-col gap-3 lg:overflow-y-auto">
        <ul class="divide-y rounded-md border">
          <li v-for="s in scenarios" :key="s.id">
            <button
              class="flex w-full items-baseline gap-2 px-3 py-2 text-left text-sm hover:bg-muted/50"
              :class="{ 'bg-muted/60': s.id === selectedId }"
              @click="selectedId = s.id"
            >
              <span class="min-w-0 flex-1">
                <span class="font-medium">{{ s.title }}</span>
                <span v-if="s.attack" class="ml-2 text-xs text-muted-foreground">{{ s.attack }}</span>
              </span>
              <span v-if="running === s.id" class="shrink-0 text-xs text-muted-foreground">Running</span>
              <span v-else-if="verdict(s.id)" class="shrink-0 text-xs" :class="verdict(s.id)!.wrong ? 'font-medium text-destructive' : 'text-muted-foreground'">
                {{ verdict(s.id)!.text }}
              </span>
            </button>
          </li>
        </ul>

        <div v-if="selected" class="space-y-3">
          <p class="text-sm text-muted-foreground">{{ selected.summary }}</p>

          <ol class="space-y-2">
            <li v-for="(step, i) in selected.steps" :key="i" class="rounded-md border px-3 py-2 text-sm">
              <code class="block font-mono text-xs break-all">$ {{ step.run }}</code>
              <p v-if="step.note" class="mt-1 text-xs text-muted-foreground">{{ step.note }}</p>
              <p class="mt-1 text-xs">
                <span class="text-muted-foreground">Rule should {{ step.expect === "fire" ? "fire" : "stay silent" }}.&nbsp;</span>
                <template v-if="selectedResult?.steps[i]">
                  <span :class="selectedResult.steps[i].pass ? '' : 'font-medium text-destructive'">
                    {{ selectedResult.steps[i].fired ? "It fired" : "It stayed silent" }} ({{ selectedResult.steps[i].events.length }}
                    {{ selectedResult.steps[i].events.length === 1 ? "event" : "events" }} read).
                  </span>
                </template>
                <span v-else-if="running === selected.id && runningStep === i" class="text-muted-foreground">Running</span>
              </p>
            </li>
          </ol>

          <p v-if="selectedResult?.error" class="flex items-start gap-2 text-sm text-destructive">
            <CircleAlert class="mt-0.5 size-4 shrink-0" /> {{ selectedResult.error }}
          </p>
          <p v-else-if="selected.gap && selectedResult && !selectedResult.pass" class="flex items-start gap-2 text-sm">
            <CircleAlert class="mt-0.5 size-4 shrink-0 text-destructive" />
            <span>{{ selected.gap }}. Before reading on, try to fix the rule below and run it again.</span>
          </p>

          <div>
            <div class="mb-1 flex items-center justify-between">
              <label class="text-xs font-medium text-muted-foreground" for="lab-rule">Sigma rule under test</label>
              <Button size="sm" variant="outline" :disabled="!!running" @click="run(selected.id)"><Play class="size-3.5" /> Run this scenario</Button>
            </div>
            <textarea
              id="lab-rule"
              v-model="rules[selected.id]"
              spellcheck="false"
              class="h-64 w-full resize-y rounded-md border bg-background p-2 font-mono text-xs leading-relaxed"
            ></textarea>
          </div>
        </div>
      </section>

      <!-- The guest, and what it logged -->
      <section class="flex min-h-0 flex-col gap-3">
        <div class="h-64 shrink-0 overflow-hidden rounded-md border bg-[#0b0d10] p-2 lg:h-[38vh]">
          <div ref="terminalEl" class="size-full" data-test-id="lab-terminal"></div>
        </div>

        <Tabs default-value="events" class="flex min-h-0 flex-1 flex-col">
          <div class="flex items-center gap-3">
            <TabsList>
              <TabsTrigger value="events">Events</TabsTrigger>
              <TabsTrigger value="sql">SQL</TabsTrigger>
            </TabsList>
            <span class="text-xs text-muted-foreground">Guest shell on ttyS0, rsyslog and auditd on ttyS1, stored in SQLite, graded by rsigma</span>
          </div>

          <TabsContent value="events" class="flex min-h-[16rem] flex-1 flex-col lg:min-h-0">
            <div class="mb-2 flex gap-1 text-xs">
              <button
                v-for="s in SOURCES"
                :key="s.id"
                class="rounded px-2 py-1"
                :class="sourceFilter === s.id ? 'bg-muted font-medium' : 'text-muted-foreground hover:text-foreground'"
                @click="sourceFilter = s.id"
              >
                {{ s.label }}
              </button>
            </div>
            <div class="min-h-0 flex-1 overflow-auto rounded-md border" data-test-id="lab-events">
              <table class="w-full text-xs">
                <tbody>
                  <tr v-for="e in shownEvents" :key="e.id" class="border-b align-top last:border-0">
                    <td class="px-2 py-1 whitespace-nowrap text-muted-foreground tabular-nums">{{ clock(e.time) }}</td>
                    <td class="px-2 py-1 whitespace-nowrap text-muted-foreground">{{ e.source }}</td>
                    <td class="px-2 py-1 font-mono break-all">
                      <span v-if="matchedIds.has(e.id)" class="mr-2 font-sans font-semibold text-destructive">Rule matched</span>{{ summary(e) }}
                    </td>
                  </tr>
                  <tr v-if="!shownEvents.length">
                    <td class="px-2 py-3 text-muted-foreground">Nothing logged yet. Run a scenario, or type a command in the terminal.</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </TabsContent>

          <TabsContent value="sql" class="flex min-h-[16rem] flex-1 flex-col gap-2 lg:min-h-0">
            <div class="flex flex-wrap gap-x-3 gap-y-1 text-xs">
              <button
                v-for="q in QUERIES"
                :key="q.label"
                class="text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
                @click="sql = q.sql"
              >
                {{ q.label }}
              </button>
            </div>
            <textarea v-model="sql" spellcheck="false" class="h-28 w-full shrink-0 resize-y rounded-md border bg-background p-2 font-mono text-xs"></textarea>
            <div class="flex items-center gap-3">
              <Button size="sm" variant="outline" @click="runQuery">Run query</Button>
              <span class="text-xs text-muted-foreground">Tables: events. Views: syslog, auditd, process_creation.</span>
            </div>
            <p v-if="queryError" class="text-xs text-destructive">{{ queryError }}</p>
            <div v-if="queryResult" class="min-h-0 flex-1 overflow-auto rounded-md border">
              <table class="w-full text-xs">
                <thead>
                  <tr class="border-b text-left">
                    <th v-for="c in queryResult.columns" :key="c" class="px-2 py-1 font-medium">{{ c }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(row, i) in queryResult.rows" :key="i" class="border-b align-top last:border-0">
                    <td v-for="(cell, j) in row" :key="j" class="px-2 py-1 font-mono whitespace-nowrap">{{ cell }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </TabsContent>
        </Tabs>
      </section>
    </div>
  </div>
</template>
