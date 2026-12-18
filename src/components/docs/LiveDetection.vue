<script setup lang="ts">
/**
 * An editable Sigma rule in the docs, converted live for a few targets and
 * tested against sample events. The pipelines that shape each query are
 * shown as editable files next to the rule: the page's own pipeline, and the
 * target's built-in pipelines as YAML. Uses the docs' shared converter and
 * rsigma engine (lib/docsEngine), which start when the first example scrolls in.
 */
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, useTemplateRef, watch } from "vue";
import { useDebounceFn } from "@vueuse/core";
import { ArrowUpRight, BookOpen, Check, CircleAlert, FlaskConical, ListFilter, LoaderCircle, Minus, Plus, RotateCcw, Workflow } from "lucide-vue-next";
import type { PrismEditor as Editor } from "prism-code-editor";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import SigmaLogo from "@/images/sigma.svg?component";
import SiemMark from "./SiemMark.vue";
import PrismEditor from "@/components/PrismEditor.vue";
import { converterReady, convertRule, evaluateRule, exportPipeline, parseTarget, warmUp, type Conversion } from "@/lib/docsEngine";
import { applyFocus, linesAt, linesNamingFields, parseRanges, ruleFields } from "./focusLines";
import { supportedSiems } from "@/types/SIEMs";
import { encodeSharePayload } from "@/stores/ShareStore";
import type { RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";

const props = withDefaults(
  defineProps<{
    /** base64 UTF-8 of the rule YAML (from the markdown fence) */
    rule: string;
    events?: string;
    /** base64 JSON: [{ yaml, target?, focus? }] */
    pipelines?: string;
    /** base64 JSON: [{ yaml, focus? }], Sigma filters applied to the rule */
    filters?: string;
    /** Comma-separated target specs: "splunk,kusto@microsoft_xdr" */
    targets?: string;
    title?: string;
    /** Rule lines to highlight: "3,5-7" */
    focus?: string;
  }>(),
  { events: "", pipelines: "", filters: "", targets: "splunk,esql,kusto@microsoft_xdr", title: "", focus: "" },
);

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
const fromB64 = (s: string) => (s ? new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0))) : "");

const original = fromB64(props.rule).replace(/\n$/, "");
const rule = ref(original);
const eventsText = fromB64(props.events);

/** The page's own pipelines: for every target, or for the one they name */
interface PagePipeline {
  original: string;
  target?: string;
  focus: string[];
}
const pagePipelines: PagePipeline[] = (props.pipelines ? (JSON.parse(fromB64(props.pipelines)) as { yaml: string; target?: string; focus?: string }[]) : []).map((p) => {
  const original = p.yaml.replace(/\n$/, "");
  return { original, target: p.target, focus: linesAt(original, parseRanges(p.focus ?? "")) };
});
const pageTexts = ref(pagePipelines.map((p) => p.original));

/** The page's Sigma filters: exclusions kept outside the rule */
const pageFilters = (props.filters ? (JSON.parse(fromB64(props.filters)) as { yaml: string; focus?: string }[]) : []).map((f) => {
  const original = f.yaml.replace(/\n$/, "");
  return { original, focus: linesAt(original, parseRanges(f.focus ?? "")) };
});
const filterTexts = ref(pageFilters.map((f) => f.original));
const activeFilters = () => filterTexts.value.filter((t) => t.trim());

const specs = computed(() => props.targets.split(",").map((s) => s.trim()).filter(Boolean));
const active = ref(specs.value[0] ?? "splunk");
const activeTarget = computed(() => parseTarget(active.value));
/** Indexes of the page pipelines that apply to the active target */
const activePage = computed(() =>
  pagePipelines.flatMap((p, i) => (!p.target || p.target === active.value || p.target === activeTarget.value.target ? [i] : [])),
);

function siemName(target: string) {
  return supportedSiems.find((s) => s.id === target)?.name ?? target;
}
function label(spec: string) {
  const { target, pipelines } = parseTarget(spec);
  return pipelines.length ? `${siemName(target)} · ${pipelines.join(" + ")}` : siemName(target);
}

const SQL = new Set(["sqlite", "athena", "clickhouse", "databricks", "openobserve", "surreal_ql"]);
const outputLanguage = computed(() => {
  const target = activeTarget.value.target;
  if (SQL.has(target)) return "sql";
  if (target === "kusto") return "kusto";
  return "splunk-spl";
});

const ruleTitle = computed(() => props.title || /^title:\s*(.+)$/m.exec(rule.value)?.[1]?.trim() || "Detection");

// ── Files: the rule and the pipelines that shape the query ─────────────
interface BuiltIn {
  yaml: string;
  original: string;
  skipped: string[];
  error: string;
  loading: boolean;
}
/** Built-in pipelines as YAML, keyed "target:name" */
const builtIns = reactive<Record<string, BuiltIn>>({});
const builtInKey = (name: string) => `${activeTarget.value.target}:${name}`;

const STARTER = `# This target uses no pipeline, so field names reach the query unchanged.
# Remove the # signs below to rename a field for it.
#
# name: My pipeline
# priority: 100
# transformations:
#   - type: field_name_mapping
#     mapping:
#       Image: process.executable
`;
const scratch = ref(STARTER);
const hasYaml = (text: string) => text.split("\n").some((line) => line.trim() && !line.trim().startsWith("#"));

type Tab = { id: string; label: string; title?: string; kind: "rule" | "filter" | "page" | "builtin" | "scratch"; name?: string; index?: number };
const tabs = computed<Tab[]>(() => {
  const list: Tab[] = [{ id: "rule", label: "rule.yml", kind: "rule" }];
  pageFilters.forEach((f, index) => {
    const title = /^title:\s*(.+)$/m.exec(f.original)?.[1]?.trim();
    // Filter titles are sentences; keep the tab short and show the title on hover
    const label = pageFilters.length > 1 ? `filter-${index + 1}.yml` : "filter.yml";
    list.push({ id: `filter:${index}`, label, title, kind: "filter", index });
  });
  for (const index of activePage.value) {
    const name = /^name:\s*(.+)$/m.exec(pagePipelines[index].original)?.[1]?.trim();
    list.push({ id: `page:${index}`, label: name ? `${slug(name)}.yml` : "pipeline.yml", kind: "page", index });
  }
  for (const name of activeTarget.value.pipelines) list.push({ id: `builtin:${name}`, label: name, kind: "builtin", name });
  if (!list.some((t) => t.kind === "page" || t.kind === "builtin")) list.push({ id: "scratch", label: "pipeline.yml", kind: "scratch" });
  return list;
});
const tab = ref("rule");
watch(tabs, (list) => {
  if (!list.some((t) => t.id === tab.value)) tab.value = "rule";
});
const current = computed(() => tabs.value.find((t) => t.id === tab.value) ?? tabs.value[0]);

async function loadBuiltIn(name: string) {
  const key = builtInKey(name);
  if (builtIns[key]) return;
  builtIns[key] = { yaml: "", original: "", skipped: [], error: "", loading: true };
  const result = await exportPipeline(activeTarget.value.target, name);
  builtIns[key] = { yaml: result.yaml.replace(/\n$/, ""), original: result.yaml.replace(/\n$/, ""), skipped: result.skipped, error: result.error, loading: false };
}
watch(current, (t) => {
  if (t.kind === "builtin" && t.name) loadBuiltIn(t.name);
});
const currentBuiltIn = computed(() => (current.value.kind === "builtin" && current.value.name ? builtIns[builtInKey(current.value.name)] : undefined));

/** Text of the file in the open tab, read and written through one model. */
const fileText = computed({
  get() {
    switch (current.value.kind) {
      case "page":
        return pageTexts.value[current.value.index!];
      case "filter":
        return filterTexts.value[current.value.index!];
      case "scratch":
        return scratch.value;
      case "builtin":
        return currentBuiltIn.value?.yaml ?? "";
      default:
        return rule.value;
    }
  },
  set(value: string) {
    switch (current.value.kind) {
      case "page":
        pageTexts.value[current.value.index!] = value;
        break;
      case "filter":
        filterTexts.value[current.value.index!] = value;
        break;
      case "scratch":
        scratch.value = value;
        break;
      case "builtin":
        if (currentBuiltIn.value) currentBuiltIn.value.yaml = value;
        break;
      default:
        rule.value = value;
    }
  },
});

const edited = computed(
  () =>
    rule.value !== original ||
    pageTexts.value.some((t, i) => t !== pagePipelines[i].original) ||
    filterTexts.value.some((t, i) => t !== pageFilters[i].original) ||
    scratch.value !== STARTER ||
    Object.values(builtIns).some((b) => b.yaml !== b.original),
);

/**
 * What the converter gets for the active target. A built-in pipeline is used
 * by name until the reader edits its YAML; from then on the edited YAML
 * replaces it.
 */
function conversionInputs() {
  const named: string[] = [];
  const yamls: string[] = [];
  for (const name of activeTarget.value.pipelines) {
    const b = builtIns[builtInKey(name)];
    if (b && !b.loading && b.yaml !== b.original) yamls.push(b.yaml);
    else named.push(name);
  }
  for (const i of activePage.value) if (pageTexts.value[i].trim()) yamls.push(pageTexts.value[i]);
  if (hasYaml(scratch.value)) yamls.push(scratch.value);
  return { named, yamls };
}

// ── Conversion ────────────────────────────────────────────────
const output = ref<Conversion>();
const converting = ref(false);
let run = 0;

async function convertActive() {
  const { named, yamls } = conversionInputs();
  const mine = ++run;
  converting.value = true;
  const result = await convertRule(rule.value, activeTarget.value.target, named, yamls, activeFilters());
  if (mine !== run) return;
  output.value = result;
  converting.value = false;
}
const outputText = computed(() => output.value?.query ?? "");
const firstErrorLine = computed(() => {
  const error = output.value?.error ?? "";
  const lines = error.trim().split("\n").filter(Boolean);
  return (lines[lines.length - 1] ?? "").trim().replace(/^sigma\.exceptions\./, "");
});

// ── Evaluation against the events ─────────────────────────────
interface TestEvent {
  event: Record<string, unknown>;
  /** What the page says should happen, from "_expect" */
  expect?: boolean;
  /** A short label for the case, from "_note" */
  note?: string;
}
const tests = computed<TestEvent[]>(() => {
  if (!eventsText) return [];
  let parsed: unknown[];
  try {
    const value = JSON.parse(eventsText);
    parsed = Array.isArray(value) ? value : [value];
  } catch {
    parsed = eventsText.split("\n").flatMap((l) => {
      try {
        return l.trim() ? [JSON.parse(l)] : [];
      } catch {
        return [];
      }
    });
  }
  return parsed.map((raw) => {
    const { _expect, _note, ...event } = raw as Record<string, unknown>;
    const expect = _expect === undefined ? undefined : _expect === true || _expect === "match";
    return { event, expect, note: typeof _note === "string" ? _note : undefined };
  });
});
const cleanEvents = computed(() => JSON.stringify(tests.value.map((t) => t.event)));

const evaluation = ref<RsigmaEvalResult | null>(null);
async function evaluate() {
  if (!tests.value.length) return;
  // The page's pipeline applies to the events too; target pipelines do not,
  // because the sample events use the rule's own field names.
  // Only pipelines for every target: one SIEM's query syntax means nothing to rsigma.
  const shared = pagePipelines.flatMap((p, i) => (p.target ? [] : [pageTexts.value[i]])).filter((t) => t.trim());
  evaluation.value = await evaluateRule(rule.value, cleanEvents.value, shared, activeFilters());
}

const matchByIndex = computed(() => new Map((evaluation.value?.matches ?? []).map((m) => [m.index, m])));
const matchCount = computed(() => evaluation.value?.matches.length ?? 0);
const evalError = computed(() => evaluation.value?.error ?? "");
const graded = computed(() => tests.value.some((t) => t.expect !== undefined));
const passing = computed(() => tests.value.filter((t, i) => t.expect !== undefined && t.expect === matchByIndex.value.has(i)).length);
const gradedCount = computed(() => tests.value.filter((t) => t.expect !== undefined).length);
const solved = computed(() => graded.value && passing.value === gradedCount.value);

/** An event's icon: green when it does what the page expects, red when it does not */
function rowTone(i: number, expect?: boolean) {
  const matched = matchByIndex.value.has(i);
  if (expect === undefined || !evaluation.value) return matched ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "bg-muted text-muted-foreground";
  if (expect !== matched) return "bg-rose-500/15 text-rose-600 dark:text-rose-400";
  return matched ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" : "bg-muted text-emerald-600/70 dark:text-emerald-400/70";
}
function rowTitle(i: number, expect?: boolean) {
  const matched = matchByIndex.value.has(i) ? "Matches" : "Does not match";
  if (expect === undefined) return matched;
  return `${matched}. Expected to ${expect ? "match" : "be ignored"}.`;
}

/** One line per event: its most telling fields first. */
function summary(event: Record<string, unknown>) {
  const preferred = ["CommandLine", "ScriptBlockText", "eventName", "eventType", "TargetObject", "QueryName", "cs-uri-query", "ClientRequestPath", "message"];
  const key = preferred.find((k) => k in event);
  const text = key ? String(event[key]) : JSON.stringify(event);
  return text.length > 140 ? text.slice(0, 140) + "…" : text;
}

// ── Focus lines ───────────────────────────────────────────────
const ruleFocus = linesAt(original, parseRanges(props.focus));
const focusFor = computed(() => {
  switch (current.value.kind) {
    case "rule":
      return ruleFocus;
    case "page":
      return pagePipelines[current.value.index!].focus;
    case "filter":
      return pageFilters[current.value.index!].focus;
    case "builtin":
      // The mappings for the fields this rule uses
      return linesNamingFields(currentBuiltIn.value?.yaml ?? "", ruleFields(rule.value));
    default:
      return [];
  }
});
let fileEditor: Editor | null = null;
function onEditorReady(editor: Editor) {
  fileEditor = editor;
  refocus(true);
  editor.on("update", () => refocus(false));
}
function refocus(scroll: boolean) {
  if (!fileEditor) return;
  const first = applyFocus(fileEditor, focusFor.value);
  // Long built-in pipelines open at the lines that matter
  if (scroll && first && current.value.kind === "builtin") {
    const scroller = fileEditor.container;
    scroller.scrollTop = Math.max(0, first.offsetTop - 24);
  }
}
watch(focusFor, () => nextTick(() => refocus(true)));

// ── Further reading on sigmahq.io, picked from what the example uses ──
const learn = computed(() => {
  const text = rule.value;
  const links: { label: string; href: string }[] = [];
  const add = (label: string, path: string) => links.push({ label, href: `https://sigmahq.io/docs/${path}` });
  if (/\|\w+/.test(text.split(/^detection:/m)[1] ?? "")) add("Modifiers", "basics/modifiers.html");
  if (/^\s*condition:.*\b(not|of|or|and)\b/m.test(text)) add("Conditions", "basics/conditions.html");
  if (/^correlation:/m.test(text)) add("Correlations", "meta/correlations.html");
  if (/^filter:/m.test(text) || /filter_/.test(text) || pageFilters.length) add("Filters", "meta/filters.html");
  if (tabs.value.length > 1) add("Pipelines", "digging-deeper/pipelines.html");
  add("Log sources", "basics/log-sources.html");
  return links.slice(0, 4);
});

// ── Lifecycle: start the engines when the example is in view ──
const root = useTemplateRef<HTMLElement>("root");
const visible = ref(false);
let observer: IntersectionObserver | null = null;
onMounted(() => {
  observer = new IntersectionObserver(
    (entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        visible.value = true;
        warmUp();
        observer?.disconnect();
      }
    },
    { rootMargin: "400px" },
  );
  if (root.value) observer.observe(root.value);
});
onBeforeUnmount(() => observer?.disconnect());

const reconvert = useDebounceFn(convertActive, 300);
const retest = useDebounceFn(evaluate, 300);
watch(rule, () => {
  reconvert();
  retest();
});
watch(
  pageTexts,
  () => {
    reconvert();
    retest();
  },
  { deep: true },
);
watch(
  filterTexts,
  () => {
    reconvert();
    retest();
  },
  { deep: true },
);
watch(scratch, reconvert);
watch(() => Object.values(builtIns).map((b) => b.yaml).join("\0"), reconvert);
watch(active, () => {
  output.value = undefined;
  convertActive();
});
watch(visible, (v) => {
  if (v) {
    convertActive();
    evaluate();
  }
});

function reset() {
  rule.value = original;
  pageTexts.value = pagePipelines.map((p) => p.original);
  filterTexts.value = pageFilters.map((f) => f.original);
  scratch.value = STARTER;
  for (const b of Object.values(builtIns)) b.yaml = b.original;
}

// ── Open in Studio: a new workspace with this rule and its pipelines ──
function openInStudio() {
  const id = crypto.randomUUID();
  const { named, yamls } = conversionInputs();
  const files = [{ id, name: slug(ruleTitle.value) || "rule", content: rule.value + "\n", type: "sigma" }];
  yamls.forEach((content, i) => files.push({ id: crypto.randomUUID(), name: i ? `docs_pipeline_${i + 1}` : "docs_pipeline", content, type: "pipeline" }));
  activeFilters().forEach((content, i) => files.push({ id: crypto.randomUUID(), name: i ? `docs_filter_${i + 1}` : "docs_filter", content, type: "filter" }));
  const payload = encodeSharePayload({
    workspace: {
      id: crypto.randomUUID(),
      name: ruleTitle.value,
      plan: "free",
      sigmaState: { selected_siem: activeTarget.value.target, selected_pipelines: named, active_sigma_rule_file_id: id },
      fileState: { files, openFiles: [id], currentlyOpenFileId: id },
    },
    timestamp: Date.now(),
    version: "1.0",
  });
  window.location.href = `${import.meta.env.BASE_URL}#${payload}`;
}

const editorHeight = computed(() => `${Math.min(Math.max(original.split("\n").length, 8), 24) * 1.5 + 1.5}rem`);
</script>

<template>
  <div ref="root" class="live not-prose my-6 rounded-xl border bg-card shadow-xs overflow-hidden" data-test-id="live-detection">
    <!-- Header: title, actions -->
    <div class="flex items-center gap-2.5 border-b bg-muted/30 px-3 py-2">
      <span class="relative flex size-5 shrink-0 items-center justify-center rounded-md bg-sky-500/10 ring-1 ring-inset ring-sky-500/20" :title="converterReady ? 'Converter ready' : 'Loading pySigma'">
        <SigmaLogo class="size-3" />
        <span
          class="absolute -right-0.5 -top-0.5 size-1.5 rounded-full ring-2 ring-card"
          :class="converterReady ? 'bg-emerald-500' : visible ? 'animate-pulse bg-amber-400' : 'bg-muted-foreground/40'"
        ></span>
      </span>
      <span class="min-w-0 truncate text-sm font-medium">{{ ruleTitle }}</span>
      <div class="ml-auto flex shrink-0 items-center gap-1">
        <button
          v-if="edited"
          type="button"
          class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-muted-foreground hover:bg-accent hover:text-foreground"
          @click="reset"
        >
          <RotateCcw class="size-3" /> Reset
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 rounded-md border bg-background px-2 py-1 text-xs font-medium shadow-xs transition-colors hover:border-primary/40 hover:text-primary"
          data-test-id="open-in-studio"
          @click="openInStudio"
        >
          Open in Studio <ArrowUpRight class="size-3" />
        </button>
      </div>
    </div>

    <div class="grid lg:grid-cols-2 lg:divide-x">
      <!-- Files: the rule and its pipelines -->
      <div class="flex min-w-0 flex-col">
        <div class="live-tabs flex items-center gap-0.5 overflow-x-auto border-b px-1.5 pt-1.5" role="tablist" data-test-id="live-tabs">
          <button
            v-for="t in tabs"
            :key="t.id"
            type="button"
            role="tab"
            :aria-selected="tab === t.id"
            class="inline-flex shrink-0 items-center gap-1.5 rounded-t-md border-b-2 px-2 py-1 font-mono text-[11px] transition-colors"
            :class="tab === t.id ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground'"
            :data-test-id="`live-tab-${t.kind}`"
            :title="t.title"
            @click="tab = t.id"
          >
            <SigmaLogo v-if="t.kind === 'rule'" class="size-3" />
            <Plus v-else-if="t.kind === 'scratch'" class="size-3" />
            <ListFilter v-else-if="t.kind === 'filter'" class="size-3 text-rose-500" />
            <Workflow v-else class="size-3" :class="t.kind === 'builtin' ? 'text-violet-500' : 'text-amber-500'" />
            {{ t.label }}
          </button>
        </div>
        <div v-if="current.kind === 'builtin' && currentBuiltIn && !currentBuiltIn.loading" class="border-b bg-violet-500/5 px-3 py-1 text-[11px] text-muted-foreground">
          <template v-if="currentBuiltIn.error">
            <CircleAlert class="inline size-3 text-destructive" /> {{ currentBuiltIn.error }}
          </template>
          <template v-else>
            Built into {{ siemName(activeTarget.target) }}. Your edits replace it for this example.
            <span v-if="currentBuiltIn.skipped.length" class="text-amber-700 dark:text-amber-400">
              Python steps not shown: {{ currentBuiltIn.skipped.join(", ") }}.
            </span>
          </template>
        </div>
        <div class="live-editor live-file" :class="{ 'is-pipeline': current.kind !== 'rule' }" :style="{ '--live-h': editorHeight }">
          <div v-if="current.kind === 'builtin' && (!currentBuiltIn || currentBuiltIn.loading)" class="flex h-full min-h-24 items-center justify-center gap-2 text-xs text-muted-foreground">
            <LoaderCircle class="size-3.5 animate-spin" /> Exporting {{ current.label }}
          </div>
          <PrismEditor
            v-else
            :key="`${active}:${tab}`"
            v-model="fileText"
            language="yaml"
            :enable-autocompletion="false"
            class="h-full"
            @ready="onEditorReady"
          />
        </div>
      </div>

      <!-- Output -->
      <div class="min-w-0 border-t lg:border-t-0 bg-muted/30">
        <div class="flex items-center gap-2 px-2 pt-2 pb-1">
          <Select v-if="specs.length > 1" v-model="active">
            <SelectTrigger size="sm" class="h-7 gap-1.5 bg-background px-2 text-xs font-medium" data-test-id="live-target" aria-label="Target">
              <SelectValue>
                <SiemMark :spec="active" />
                <span>{{ label(active) }}</span>
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem v-for="spec in specs" :key="spec" :value="spec" class="text-xs">
                <SiemMark :spec="spec" />
                <span>{{ label(spec) }}</span>
              </SelectItem>
            </SelectContent>
          </Select>
          <span v-else class="flex items-center gap-1.5 px-1 text-xs font-medium">
            <SiemMark :spec="active" />
            {{ label(active) }}
          </span>
          <span class="ml-auto pr-1 text-[11px] text-muted-foreground tabular-nums">
            <template v-if="converting && !converterReady">loading pySigma</template>
            <template v-else-if="converting">converting</template>
            <template v-else-if="output && !output.error">{{ output.ms }} ms</template>
          </span>
        </div>
        <div class="live-editor live-output relative" :style="{ '--live-h': editorHeight }" data-test-id="live-output">
          <div v-if="!output && visible" class="absolute inset-0 flex items-center justify-center gap-2 text-xs text-muted-foreground">
            <LoaderCircle class="size-3.5 animate-spin" />
            {{ converterReady ? "Installing backend" : "Loading pySigma in your browser" }}
          </div>
          <div v-else-if="output?.error" class="p-3 font-mono text-xs text-destructive whitespace-pre-wrap" data-test-id="live-error">{{ firstErrorLine }}</div>
          <PrismEditor
            v-else-if="output"
            :model-value="outputText"
            :language="outputLanguage"
            read-only
            word-wrap
            :enable-autocompletion="false"
            class="h-full"
          />
        </div>

      </div>
    </div>

    <!-- Events -->
    <div v-if="tests.length" class="border-t" data-test-id="live-events">
      <div class="flex items-center gap-2 px-3 pt-2 pb-1">
        <FlaskConical class="size-3.5 text-emerald-600 dark:text-emerald-400" />
        <span class="text-xs font-medium">Test events</span>
        <!-- Completion: how many events behave as the page expects; the raw match count on hover -->
        <div v-if="evaluation && !evalError" class="group/progress relative ml-auto flex items-center gap-2" :title="`${matchCount} of ${tests.length} events match`">
          <span
            class="pointer-events-none text-[11px] text-muted-foreground tabular-nums opacity-0 transition-opacity group-hover/progress:opacity-100"
            data-test-id="live-match-count"
            >{{ matchCount }} of {{ tests.length }} match</span
          >
          <template v-if="graded">
            <div
              class="h-1.5 w-20 overflow-hidden rounded-full bg-muted sm:w-28"
              role="progressbar"
              :aria-valuenow="passing"
              :aria-valuemax="gradedCount"
              aria-label="Events that behave as expected"
            >
              <div
                class="h-full rounded-full transition-[width] duration-500"
                :class="solved ? 'bg-emerald-500' : 'bg-amber-500'"
                :style="{ width: `${(passing / gradedCount) * 100}%` }"
              ></div>
            </div>
            <span
              class="inline-flex items-center gap-1 text-[11px] font-medium tabular-nums"
              :class="solved ? 'text-emerald-700 dark:text-emerald-400' : 'text-muted-foreground'"
              data-test-id="live-pass-count"
              :data-solved="solved"
            >
              <Check v-if="solved" class="size-3" />{{ passing }}/{{ gradedCount }}<span class="sr-only"> as expected</span>
            </span>
          </template>
        </div>
        <span v-if="evalError" class="text-[11px] text-destructive truncate">{{ evalError }}</span>
      </div>
      <ul class="pb-1">
        <li
          v-for="({ event, expect, note }, i) in tests"
          :key="i"
          class="flex items-center gap-2 px-3 py-1 text-xs"
          :data-match="matchByIndex.has(i) ? 'true' : 'false'"
        >
          <span
            class="flex size-4 shrink-0 items-center justify-center rounded-full"
            :class="rowTone(i, expect)"
            :title="rowTitle(i, expect)"
          >
            <Check v-if="matchByIndex.has(i)" class="size-3" />
            <Minus v-else class="size-3" />
          </span>
          <span v-if="note" class="shrink-0 text-muted-foreground">{{ note }}</span>
          <code class="truncate font-mono text-[12px]" :title="JSON.stringify(event, null, 2)">{{ summary(event) }}</code>
          <span v-if="matchByIndex.get(i)" class="ml-auto hidden sm:flex gap-1">
            <span
              v-for="sel in (matchByIndex.get(i)!.matched_rules[0]?.matched_selections ?? []).filter((s) => !s.startsWith('__'))"
              :key="sel"
              class="font-mono text-[10px] text-muted-foreground"
            >{{ sel }}</span>
          </span>
        </li>
      </ul>
    </div>

    <!-- Further reading -->
    <div class="flex flex-wrap items-center gap-x-3 gap-y-1 border-t bg-muted/20 px-3 py-1.5 text-[11px] text-muted-foreground" data-test-id="live-learn">
      <span class="inline-flex items-center gap-1"><BookOpen class="size-3" /> sigmahq.io</span>
      <a v-for="link in learn" :key="link.href" :href="link.href" target="_blank" rel="noopener" class="hover:text-primary">{{ link.label }}</a>
    </div>
  </div>
</template>

<style scoped>
.live-editor {
  /* Phones stack the panes: each is as tall as its text, the output capped */
  height: auto;
}
.live-output {
  min-height: 4rem;
  max-height: 22rem;
  overflow: auto;
}
/* Side by side, both panes share the rule's height */
@media (min-width: 64rem) {
  .live-editor,
  .live-output {
    height: var(--live-h);
    max-height: none;
  }
}
/* Focus lines: the lines the text is about stand out, the rest step back */
.live-file :deep(.pce-line) {
  transition: opacity 150ms;
}
.live-file :deep(.has-focus .pce-line:not(.focus-line)) {
  opacity: 0.45;
}
.live-file:hover :deep(.has-focus .pce-line),
.live-file:focus-within :deep(.has-focus .pce-line) {
  opacity: 1;
}
.live-file :deep(.pce-line.focus-line) {
  background: color-mix(in oklab, var(--primary) 9%, transparent);
  box-shadow: inset 2px 0 0 var(--primary);
}
.live-tabs {
  scrollbar-width: none;
}
.live-editor :deep(.prism-code-editor) {
  height: 100%;
  background: transparent;
  font-size: 13px;
}
</style>
