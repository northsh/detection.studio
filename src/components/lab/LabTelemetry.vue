<script lang="ts" setup>
/** What the guest logged: the event table with its filters and inspector, the rules that fired, and SQL over the store. */
import { computed, ref } from "vue";
import { Search, X } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { useLab } from "@/composables/useLab";
import type { LabEvent, LabSource } from "@/lib/lab/ingest";
import type { QueryResult } from "@/lib/lab/store";

const lab = useLab();

type Tab = "events" | "detections" | "sql";
const tab = ref<Tab>("events");

const SOURCES: { id: LabSource | "all"; label: string }[] = [
  { id: "all", label: "All" },
  { id: "process_creation", label: "process" },
  { id: "auditd", label: "auditd" },
  { id: "syslog", label: "syslog" },
];

const LIMIT = 400;
/** Newest first. */
const rows = computed(() => lab.visibleEvents.value.slice(-LIMIT).reverse());

const scopeLabel = computed(() => {
  const s = lab.scope.value;
  if (s === "all") return "";
  return s === "test" ? (lab.selected.value?.title ?? "") : `Step ${s + 1} of ${lab.selected.value?.title ?? ""}`;
});

const clock = (time: string) => time.slice(11, 23);
const program = (e: LabEvent) =>
  e.source === "syslog" ? e.app : e.source === "process_creation" ? String(e.data.Image ?? "").replace(/^.*\//, "") : String(e.data.type ?? "");
function summary(e: LabEvent): string {
  if (e.source === "syslog") return String(e.data.message);
  if (e.source === "process_creation") return String(e.data.CommandLine);
  const d = e.data;
  if (d.type === "EXECVE") return Array.from({ length: Number(d.argc ?? 0) }, (_, i) => d[`a${i}`]).join(" ");
  if (d.type === "PATH") return `${d.name}  ${d.nametype ?? ""}`;
  if (d.type === "SYSCALL") return `${d.SYSCALL ?? `syscall ${d.syscall}`}  ${d.exe ?? ""}  key=${d.key ?? ""}`;
  if (d.type === "PROCTITLE") return String(d.proctitle);
  if (d.type === "CWD") return String(d.cwd);
  return e.raw.replace(/^type=\S+ msg=audit\([^)]*\): ?/, "");
}

const fields = computed(() => Object.entries(lab.selectedEvent.value?.data ?? {}));

// Rules that fired, over the selected test's steps
const detections = computed(() => {
  const byRule = new Map<string, { title: string; level: string; origin: string; steps: number[]; events: number }>();
  for (const [index, step] of (lab.selectedResult.value?.steps ?? []).entries())
    for (const d of step.detections) {
      const row = byRule.get(d.rule.title) ?? { title: d.rule.title, level: d.rule.level ?? "", origin: d.rule.origin, steps: [], events: 0 };
      row.steps.push(index + 1);
      row.events += d.events.length;
      byRule.set(d.rule.title, row);
    }
  const order = ["critical", "high", "medium", "low", "informational", ""];
  return [...byRule.values()].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
});
const undetected = computed(() => (lab.selectedResult.value?.steps ?? []).flatMap((s, i) => (s.step.expect === "fire" && !s.fired ? [i + 1] : [])));

function showRule(title: string) {
  lab.scope.value = "test";
  lab.ruleFilter.value = title;
  tab.value = "events";
}

// SQL
const QUERIES = [
  { label: "Programs run", sql: "SELECT time, test, step, User, Image, CommandLine, ParentCommandLine\nFROM process_creation\nORDER BY id DESC\nLIMIT 50" },
  {
    label: "Events per test and source",
    sql: "SELECT test, step, source, count(*) AS events\nFROM events\nWHERE test IS NOT NULL\nGROUP BY test, step, source\nORDER BY test, step",
  },
  { label: "Auth messages", sql: "SELECT time, program, message\nFROM syslog\nWHERE facility IN ('auth', 'authpriv')\nORDER BY id DESC\nLIMIT 50" },
  { label: "Watched files touched", sql: "SELECT time, test, name, raw\nFROM auditd\nWHERE type = 'PATH' AND name LIKE '/etc/%'\nORDER BY id DESC\nLIMIT 50" },
  {
    label: "Parents of each binary",
    sql: "SELECT Image, ParentImage, count(*) AS runs\nFROM process_creation\nGROUP BY Image, ParentImage\nORDER BY runs DESC",
  },
];
const sql = ref(QUERIES[0].sql);
const queryResult = ref<QueryResult | null>(null);
const queryError = ref("");

function runQuery() {
  queryError.value = "";
  try {
    queryResult.value = lab.query(sql.value);
  } catch (e) {
    queryResult.value = null;
    queryError.value = e instanceof Error ? e.message : String(e);
  }
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-9 shrink-0 items-end gap-4 border-b px-3 text-sm">
      <button
        v-for="t in [
          { id: 'events', label: `Events (${lab.telemetryCount.value})` },
          { id: 'detections', label: `Detections (${detections.length})` },
          { id: 'sql', label: 'SQL' },
        ] as { id: Tab; label: string }[]"
        :key="t.id"
        class="-mb-px border-b-2 pb-2 tabular-nums"
        :class="tab === t.id ? 'border-primary font-medium' : 'border-transparent text-muted-foreground hover:text-foreground'"
        :data-test-id="`lab-tab-${t.id}`"
        @click="tab = t.id"
      >
        {{ t.label }}
      </button>
    </div>

    <!-- Events -->
    <div v-show="tab === 'events'" class="flex min-h-0 flex-1 flex-col">
      <div class="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b px-2.5 py-1.5 text-xs">
        <label class="flex h-6 min-w-32 flex-1 items-center gap-1.5 rounded border px-1.5">
          <Search class="size-3 shrink-0 text-muted-foreground" />
          <input
            v-model="lab.search.value"
            placeholder="Search fields and values"
            aria-label="Search events"
            class="min-w-0 flex-1 bg-transparent outline-none placeholder:text-muted-foreground"
          />
        </label>
        <div class="flex">
          <button
            v-for="s in SOURCES"
            :key="s.id"
            class="rounded px-1.5 py-0.5"
            :class="lab.sourceFilter.value === s.id ? 'bg-muted font-medium' : 'text-muted-foreground hover:text-foreground'"
            @click="lab.sourceFilter.value = s.id"
          >
            {{ s.label }}
          </button>
        </div>
        <label class="flex items-center gap-1.5"><input v-model="lab.matchedOnly.value" type="checkbox" class="accent-primary" /> Matched</label>
      </div>

      <!-- What narrows the table, each with a way out -->
      <div v-if="scopeLabel || lab.ruleFilter.value" class="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-b bg-muted/40 px-2.5 py-1 text-xs">
        <span v-if="scopeLabel" class="flex min-w-0 items-center gap-1">
          <span class="truncate">{{ scopeLabel }}</span>
          <button class="rounded p-0.5 hover:bg-muted" title="Show events of every test" @click="lab.scope.value = 'all'"><X class="size-3" /></button>
        </span>
        <span v-if="lab.ruleFilter.value" class="flex min-w-0 items-center gap-1">
          <span class="truncate">Matched by {{ lab.ruleFilter.value }}</span>
          <button class="rounded p-0.5 hover:bg-muted" title="Show events of every rule" @click="lab.ruleFilter.value = null"><X class="size-3" /></button>
        </span>
        <button
          v-if="lab.scope.value === 'all' && lab.selectedResult.value"
          class="text-muted-foreground hover:text-foreground"
          @click="lab.scope.value = 'test'"
        >
          Only this test
        </button>
      </div>
      <button
        v-else-if="lab.selectedResult.value"
        class="shrink-0 border-b px-2.5 py-1 text-left text-xs text-muted-foreground hover:text-foreground"
        @click="lab.scope.value = 'test'"
      >
        Showing every test's events. Show only {{ lab.selected.value?.title }}
      </button>

      <div class="min-h-0 flex-1 overflow-auto" data-test-id="lab-events">
        <table class="w-full border-separate border-spacing-0 text-xs">
          <thead class="sticky top-0 z-10 bg-background text-left text-[11px] text-muted-foreground">
            <tr>
              <th class="border-b py-1 pr-2 pl-2.5 font-medium">Time</th>
              <th class="border-b px-2 py-1 font-medium">Source</th>
              <th class="border-b px-2 py-1 font-medium">Program</th>
              <th class="w-full border-b px-2 py-1 font-medium">Event</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="e in rows"
              :key="e.id"
              class="cursor-pointer align-top hover:bg-muted/50"
              :class="e.id === lab.selectedEventId.value ? 'bg-muted' : ''"
              @click="lab.selectedEventId.value = lab.selectedEventId.value === e.id ? null : e.id"
            >
              <td
                class="border-b border-l-2 py-[3px] pr-2 pl-2 whitespace-nowrap text-muted-foreground tabular-nums"
                :class="lab.matched.value.has(e.id) ? 'border-l-destructive' : 'border-l-transparent'"
              >
                {{ clock(e.time) }}
              </td>
              <td class="border-b px-2 py-[3px] whitespace-nowrap text-muted-foreground">{{ e.source === "process_creation" ? "process" : e.source }}</td>
              <td class="max-w-28 truncate border-b px-2 py-[3px] whitespace-nowrap">{{ program(e) }}</td>
              <td class="border-b px-2 py-[3px] font-mono break-all">
                <span v-if="lab.matched.value.has(e.id)" class="mr-1.5 font-sans font-semibold text-destructive">{{ lab.matched.value.get(e.id)![0] }}</span>
                <span class="line-clamp-2">{{ summary(e) }}</span>
              </td>
            </tr>
            <tr v-if="!rows.length">
              <td colspan="4" class="px-2.5 py-3 text-muted-foreground">
                {{ lab.events.value.length ? "0 events match these filters." : "Nothing logged yet. Run a test, or type a command in the terminal." }}
              </td>
            </tr>
          </tbody>
        </table>
        <p v-if="lab.visibleEvents.value.length > LIMIT" class="px-2.5 py-2 text-xs text-muted-foreground">
          Showing the newest {{ LIMIT }} of {{ lab.visibleEvents.value.length }}. Narrow the filters, or query the store on the SQL tab.
        </p>
      </div>

      <!-- Inspector -->
      <div v-if="lab.selectedEvent.value" class="flex max-h-[45%] shrink-0 flex-col border-t" data-test-id="lab-inspector">
        <div class="flex h-7 shrink-0 items-center gap-2 border-b bg-muted/40 px-2.5 text-xs">
          <span class="font-medium">Event {{ lab.selectedEvent.value.id }}</span>
          <span class="text-muted-foreground">{{ lab.selectedEvent.value.source }}, {{ lab.selectedEvent.value.time }}</span>
          <button class="ml-auto rounded p-0.5 hover:bg-muted" title="Close" @click="lab.selectedEventId.value = null"><X class="size-3.5" /></button>
        </div>
        <div class="min-h-0 overflow-auto px-2.5 py-1.5 text-xs">
          <p v-if="lab.matched.value.has(lab.selectedEvent.value.id)" class="mb-1.5">
            <span class="text-muted-foreground">Matched by </span>
            <span class="font-medium text-destructive">{{ lab.matched.value.get(lab.selectedEvent.value.id)!.join(", ") }}</span>
          </p>
          <table class="w-full">
            <tbody>
              <tr v-for="[key, value] in fields" :key="key" class="align-top">
                <td class="py-px pr-3 whitespace-nowrap text-muted-foreground">{{ key }}</td>
                <td class="w-full py-px font-mono break-all">{{ value }}</td>
              </tr>
            </tbody>
          </table>
          <p v-if="lab.selectedEvent.value.raw" class="mt-1.5 border-t pt-1.5 font-mono break-all text-muted-foreground">{{ lab.selectedEvent.value.raw }}</p>
          <p v-else class="mt-1.5 border-t pt-1.5 text-muted-foreground">Built from the execve event's SYSCALL, EXECVE and CWD audit records.</p>
        </div>
      </div>
    </div>

    <!-- Detections -->
    <div v-show="tab === 'detections'" class="min-h-0 flex-1 overflow-auto">
      <p v-if="!lab.selectedResult.value" class="px-3 py-3 text-sm text-muted-foreground">
        Run {{ lab.selected.value?.title ?? "a test" }} to see which rules fire.
      </p>
      <template v-else>
        <p v-if="undetected.length" class="border-b px-3 py-2 text-sm">
          <span class="font-medium text-destructive">{{ undetected.length === 1 ? "Step" : "Steps" }} {{ undetected.join(", ") }}</span>
          should have been detected and no rule fired.
        </p>
        <table v-if="detections.length" class="w-full text-xs">
          <thead class="text-left text-[11px] text-muted-foreground">
            <tr>
              <th class="border-b px-3 py-1 font-medium">Level</th>
              <th class="w-full border-b px-2 py-1 font-medium">Rule</th>
              <th class="border-b px-2 py-1 font-medium">Steps</th>
              <th class="border-b px-3 py-1 text-right font-medium">Events</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in detections" :key="d.title" class="cursor-pointer align-top hover:bg-muted/50" @click="showRule(d.title)">
              <td
                class="border-b px-3 py-1.5 whitespace-nowrap"
                :class="d.level === 'critical' || d.level === 'high' ? 'font-medium' : 'text-muted-foreground'"
              >
                {{ d.level }}
              </td>
              <td class="border-b px-2 py-1.5">
                <span class="font-medium">{{ d.title }}</span>
                <span v-if="d.origin !== 'test'" class="block font-mono text-[11px] break-all text-muted-foreground">{{ d.origin }}</span>
              </td>
              <td class="border-b px-2 py-1.5 whitespace-nowrap tabular-nums">{{ d.steps.join(", ") }}</td>
              <td class="border-b px-3 py-1.5 text-right tabular-nums">{{ d.events }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="px-3 py-3 text-sm text-muted-foreground">0 rules fired on this test.</p>
      </template>
    </div>

    <!-- SQL -->
    <div v-show="tab === 'sql'" class="flex min-h-0 flex-1 flex-col">
      <div class="flex shrink-0 flex-wrap gap-x-3 gap-y-0.5 border-b px-2.5 py-1.5 text-xs">
        <button
          v-for="q in QUERIES"
          :key="q.label"
          class="text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
          @click="((sql = q.sql), runQuery())"
        >
          {{ q.label }}
        </button>
      </div>
      <textarea
        v-model="sql"
        spellcheck="false"
        aria-label="SQL query"
        class="h-28 w-full shrink-0 resize-y border-b bg-transparent p-2.5 font-mono text-xs outline-none"
        @keydown.ctrl.enter.prevent="runQuery"
        @keydown.meta.enter.prevent="runQuery"
      ></textarea>
      <div class="flex shrink-0 items-center gap-3 border-b px-2.5 py-1.5">
        <Button size="sm" variant="outline" class="h-7 text-xs" :disabled="lab.status.value !== 'ready'" @click="runQuery">Run query</Button>
        <span class="text-xs text-muted-foreground">SQLite. Table: events. Views: process_creation, auditd, syslog.</span>
      </div>
      <p v-if="queryError" class="px-2.5 py-2 text-xs text-destructive">{{ queryError }}</p>
      <div v-if="queryResult" class="min-h-0 flex-1 overflow-auto">
        <table class="w-full border-separate border-spacing-0 text-xs">
          <thead class="sticky top-0 bg-background text-left text-[11px] text-muted-foreground">
            <tr>
              <th v-for="c in queryResult.columns" :key="c" class="border-b px-2.5 py-1 font-medium whitespace-nowrap">{{ c }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(row, i) in queryResult.rows" :key="i" class="align-top hover:bg-muted/50">
              <td v-for="(cell, j) in row" :key="j" class="max-w-md truncate border-b px-2.5 py-[3px] font-mono whitespace-nowrap" :title="String(cell ?? '')">
                {{ cell }}
              </td>
            </tr>
            <tr v-if="!queryResult.rows.length">
              <td :colspan="queryResult.columns.length" class="px-2.5 py-2 text-muted-foreground">No rows.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
