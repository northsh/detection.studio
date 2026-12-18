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
import { ArrowUpRight, ChevronRight, CircleAlert, FlaskConical, ListFilter, LoaderCircle, Plus, RotateCcw, TriangleAlert, Workflow } from "lucide-vue-next";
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

/**
 * What an event's result means, in detection terms. Correctness leads: the
 * verdict says whether the rule did what the page expects, and words and
 * shapes carry it, so no one needs to tell green from red.
 */
type Verdict = "caught" | "ignored" | "missed" | "false-positive" | "matches" | "no-match" | "pending";
function verdict(i: number, expect?: boolean): Verdict {
  if (!evaluation.value || evalError.value) return "pending";
  const matched = matchByIndex.value.has(i);
  if (expect === undefined) return matched ? "matches" : "no-match";
  if (expect) return matched ? "caught" : "missed";
  return matched ? "false-positive" : "ignored";
}
const VERDICT: Record<Verdict, { label: string; wrong?: boolean; graded: boolean; explain: string }> = {
  caught: { label: "Caught", graded: true, explain: "Should match, and it does." },
  ignored: { label: "Ignored", graded: true, explain: "Should be ignored, and it is." },
  missed: { label: "Missed", wrong: true, graded: true, explain: "Should match, but the rule misses it." },
  "false-positive": { label: "False positive", wrong: true, graded: true, explain: "Should be ignored, but the rule matches it." },
  matches: { label: "Matches", graded: false, explain: "Matches the rule." },
  "no-match": { label: "No match", graded: false, explain: "Does not match the rule." },
  pending: { label: "", graded: false, explain: "" },
};

// Rows open to show the whole event, with the rule's fields picked out
const openRows = reactive(new Set<number>());
const toggleRow = (i: number) => (openRows.has(i) ? openRows.delete(i) : openRows.add(i));
const usedFields = computed(() => new Set(ruleFields(rule.value)));
function fieldsOf(event: Record<string, unknown>) {
  return Object.entries(event)
    .map(([key, value]) => ({ key, value: typeof value === "string" ? value : JSON.stringify(value), used: usedFields.value.has(key) }))
    .sort((x, y) => Number(y.used) - Number(x.used));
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
// sigmahq.io sections for what this rule uses (VitePress anchors: lowercase,
// punctuation runs become "-", a leading digit gains "_")
const MODIFIER_ANCHORS: Record<string, string> = {
  base64: "base64-base64offset", base64offset: "base64-base64offset",
  utf16: "wide", utf16le: "wide", utf16be: "wide", wide: "wide",
};
const MODIFIERS = new Set(["all", "base64", "base64offset", "cased", "cidr", "contains", "endswith", "exists", "expand", "fieldref", "gt", "gte", "lt", "lte", "re", "startswith", "utf16", "utf16le", "utf16be", "wide", "windash"]);
const learn = computed(() => {
  const text = rule.value;
  const detection = text.split(/^detection:/m)[1]?.split(/^\S/m)[0] ?? "";
  const condition = (text.match(/^\s*condition:\s*(.*)$/m)?.[1] ?? "").toLowerCase();
  const links: { label: string; href: string }[] = [];
  const add = (label: string, path: string) => {
    const href = `https://sigmahq.io/docs/${path}`;
    if (!links.some((l) => l.href === href)) links.push({ label, href });
  };
  const used = [...new Set([...detection.matchAll(/\|([a-z0-9]+)/g)].map((m) => m[1]).filter((m) => MODIFIERS.has(m)))];
  for (const m of used) add(`|${m}`, `basics/modifiers.html#${MODIFIER_ANCHORS[m] ?? m}`);
  if (/\ball of them\b/.test(condition)) add("all of them", "basics/conditions.html#all-of-them");
  else if (/\b1 of them\b/.test(condition)) add("1 of them", "basics/conditions.html#_1-of-them");
  if (/\ball of \w+\*/.test(condition)) add("all of selection_*", "basics/conditions.html#all-of-search-pattern");
  if (/\b1 of \w+\*/.test(condition)) add("1 of filter_*", "basics/conditions.html#_1-of-search-pattern");
  if (/\bnot\b/.test(condition)) add("not", "basics/conditions.html#not");
  const correlation = text.match(/^\s*type:\s*(event_count|value_count|temporal_ordered|temporal)\s*$/m)?.[1];
  if (/^correlation:/m.test(text) && correlation) add(correlation, `meta/correlations.html#${correlation.replace(/_/g, "-")}`);
  if (pageFilters.length) add("Filters", "meta/filters.html#referencing-rules-by-name-id");
  if (tabs.value.length > 1) add("Pipelines", "digging-deeper/pipelines.html#how-a-pipeline-works");
  if (links.length < 3) add("Log sources", "basics/log-sources.html#logsource-basics");
  return links.slice(0, 6);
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
  <div ref="root" class="not-prose my-6" data-test-id="live-detection">
  <div class="live rounded-xl border bg-card shadow-xs overflow-hidden">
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
        <FlaskConical class="size-3.5 text-muted-foreground" />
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
                :class="solved ? 'bg-foreground/70' : 'bg-orange-500'"
                :style="{ width: `${(passing / gradedCount) * 100}%` }"
              ></div>
            </div>
            <span
              class="inline-flex items-center gap-1 text-[11px] font-medium tabular-nums"
              :class="solved ? 'text-foreground' : 'text-orange-700 dark:text-orange-300'"
              data-test-id="live-pass-count"
              :data-solved="solved"
            >
              <TriangleAlert v-if="!solved" class="size-3" />{{ passing }}/{{ gradedCount }} correct<span class="sr-only">, as expected</span>
            </span>
          </template>
        </div>
        <span v-if="evalError" class="text-[11px] text-destructive truncate">{{ evalError }}</span>
      </div>
      <ul class="pb-1">
        <li v-for="({ event, expect, note }, i) in tests" :key="i" :data-match="matchByIndex.has(i) ? 'true' : 'false'" :data-verdict="verdict(i, expect)">
          <button
            type="button"
            class="group/row flex w-full items-start gap-2 px-3 py-1.5 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none"
                        :aria-expanded="openRows.has(i)"
            :title="VERDICT[verdict(i, expect)].explain"
            @click="toggleRow(i)"
          >
            <ChevronRight class="mt-0.5 size-3 shrink-0 text-muted-foreground transition-transform" :class="openRows.has(i) ? 'rotate-90' : ''" />
            <!-- Verdict: a shape and a word, so it reads without colour -->
            <span
              v-if="verdict(i, expect) !== 'pending'"
              class="inline-flex w-[6.5rem] shrink-0 items-center gap-1"
              :class="
                VERDICT[verdict(i, expect)].wrong ? 'font-semibold text-orange-700 dark:text-orange-300' : 'font-normal text-muted-foreground'
              "
            >
              <TriangleAlert v-if="VERDICT[verdict(i, expect)].wrong" class="size-3.5 shrink-0" />
              {{ VERDICT[verdict(i, expect)].label }}
            </span>
            <!-- What happens, in plain words, then the raw command it comes from -->
            <span class="flex min-w-0 flex-1 flex-col">
              <span v-if="note" class="text-foreground/90">{{ note }}</span>
              <code class="truncate bg-transparent p-0 font-mono text-[11.5px] text-muted-foreground group-hover/row:text-foreground/80">{{ summary(event) }}</code>
            </span>
          </button>
          <div v-if="openRows.has(i)" class="mx-3 mb-2 ml-8 rounded-md border bg-muted/30 px-3 py-2 text-xs" data-test-id="live-event-detail">
            <p v-if="verdict(i, expect) !== 'pending'" class="mb-1.5 text-muted-foreground">
              {{ VERDICT[verdict(i, expect)].explain }}
              <template v-if="matchByIndex.get(i)">
                Matched
                <code
                  v-for="sel in (matchByIndex.get(i)!.matched_rules[0]?.matched_selections ?? []).filter((x) => !x.startsWith('__'))"
                  :key="sel"
                  class="mr-1 font-mono text-[11px] text-foreground"
                  >{{ sel }}</code
                >
              </template>
            </p>
            <dl class="grid grid-cols-[minmax(0,max-content)_minmax(0,1fr)] gap-x-3 gap-y-0.5 font-mono text-[11.5px]">
              <template v-for="f in fieldsOf(event)" :key="f.key">
                <dt :class="f.used ? 'font-semibold text-foreground' : 'text-muted-foreground'">{{ f.key }}</dt>
                <dd class="break-all" :class="f.used ? 'text-foreground' : 'text-muted-foreground'">{{ f.value }}</dd>
              </template>
            </dl>
            <p class="mt-1.5 text-[10.5px] text-muted-foreground">Bold fields are the ones the rule reads.</p>
          </div>
        </li>
      </ul>
    </div>

  </div>

    <!-- Further reading: outside the box, quiet, and plainly off-site -->
    <p v-if="learn.length" class="mt-1.5 flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 px-1 text-[11px] text-muted-foreground/80" data-test-id="live-learn">
      <span>Sigma reference:</span>
      <a
        v-for="link in learn"
        :key="link.href"
        :href="link.href"
        target="_blank"
        rel="noopener"
        class="inline-flex items-baseline gap-0.5 font-mono decoration-muted-foreground/40 underline-offset-2 hover:text-foreground hover:underline"
        :title="`Opens ${link.href.replace('https://', '')} in a new tab`"
        >{{ link.label }}<ArrowUpRight class="size-2.5 self-center opacity-60" /><span class="sr-only"> (sigmahq.io, opens in a new tab)</span></a
      >
    </p>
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
