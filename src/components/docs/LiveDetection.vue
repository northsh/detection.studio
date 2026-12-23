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
import {
  ArrowUpRight,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  ListChecks,
  ListFilter,
  LoaderCircle,
  Plus,
  RotateCcw,
  TriangleAlert,
  Workflow,
} from "lucide-vue-next";
import type { PrismEditor as Editor } from "prism-code-editor";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import SigmaLogo from "@/images/sigma.svg?component";
import SiemMark from "./SiemMark.vue";
import LiveReplay from "./LiveReplay.vue";
import PrismEditor from "@/components/PrismEditor.vue";
import { converterReady, convertRule, evaluateRule, exportPipeline, parseTarget, warmUp, type Conversion } from "@/lib/docsEngine";
import { PLATFORMS, platformOf } from "@/lib/docsPlatforms";
import { applyFocus, linesAt, linesNamingFields, parseRanges, ruleFields } from "./focusLines";
import { supportedSiems } from "@/types/SIEMs";
import { exampleSeed, formatFor, type DocsExample } from "@/lib/docsExamples";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { useRoute, useRouter } from "vue-router";
import type { RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import { queryLanguageFor } from "@/lib/queryLanguages";
import { settle } from "@/lib/motion";
import { celebrate } from "@/lib/celebrate";
import { preferredSpec } from "@/lib/docsLanguage";
import { useDocsLanguage } from "@/composables/useDocsLanguage";
import { vEdgeFade } from "@/lib/edgeFade";

const props = withDefaults(
  defineProps<{
    /** base64 UTF-8 of the rule YAML (from the markdown fence) */
    rule: string;
    events?: string;
    /** base64 JSON: runs of events for a correlation rule (src/lib/docsReplay.ts) */
    replay?: string;
    /** base64 JSON: [{ yaml, target?, focus? }] */
    pipelines?: string;
    /** base64 JSON: [{ yaml, focus? }], Sigma filters applied to the rule */
    filters?: string;
    /** Comma-separated target specs: "splunk,kusto@microsoft_xdr". The markdown fills in the page's own (src/docs/liveTargets.ts) */
    targets?: string;
    /** Platforms the page applies to that have no query for this rule: "sentinel,secops" */
    missing?: string;
    title?: string;
    /** Rule lines to highlight: "3,5-7" */
    focus?: string;
    /** A teaching exercise: no Open in Studio button */
    tutorial?: boolean;
    /** The page asks the reader to fix this block: the events bar says when it is not finished */
    asks?: boolean;
    /** Every target's query at once, below the rule, instead of a target picker */
    stacked?: boolean;
    /** Output format: "savedsearches" for every target, or "splunk:savedsearches,esql:siem_rule_ndjson" */
    format?: string;
    /** The file tab to open first: "filter" or "pipeline" (the rule by default) */
    open?: string;
  }>(),
  {
    events: "",
    replay: "",
    pipelines: "",
    filters: "",
    targets: "splunk,esql,kusto@microsoft_xdr",
    missing: "",
    title: "",
    focus: "",
    tutorial: false,
    asks: false,
    stacked: false,
    format: "",
    open: "",
  },
);

const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_|_$/g, "");
const fromB64 = (s: string) => (s ? new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0))) : "");

const original = fromB64(props.rule).replace(/\n$/, "");
const rule = ref(original);
const eventsText = fromB64(props.events);
const replayText = fromB64(props.replay);

/** The page's own pipelines: for every target, or for the one they name */
interface PagePipeline {
  original: string;
  target?: string;
  focus: string[];
}
const pagePipelines: PagePipeline[] = (
  props.pipelines ? (JSON.parse(fromB64(props.pipelines)) as { yaml: string; target?: string; focus?: string }[]) : []
).map((p) => {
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
const filtersInUse = computed(() => filterTexts.value.filter((t) => t.trim()));
const activeFilters = () => filtersInUse.value;

const specs = computed(() =>
  props.targets
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
);
const active = ref(specs.value[0] ?? "splunk");
// The header's language, once mounted: the prerendered page holds the page's own order
const language = useDocsLanguage();
const openInLanguage = () => (active.value = preferredSpec(specs.value, language.value) ?? active.value);
onMounted(() => language.value && openInLanguage());
watch(language, openInLanguage);
const activeTarget = computed(() => parseTarget(active.value));
/** Indexes of the page pipelines that apply to the active target */
const pageFor = (spec: string) => pagePipelines.flatMap((p, i) => (!p.target || p.target === spec || p.target === parseTarget(spec).target ? [i] : []));
const activePage = computed(() => pageFor(active.value));

function siemName(target: string) {
  return supportedSiems.find((s) => s.id === target)?.name ?? target;
}
function label(spec: string) {
  const { target, pipelines } = parseTarget(spec);
  // Defender and Sentinel share a language, so a list with both needs the product's name
  const name = target === "kusto" && pipelines.length ? (platformOf(spec)?.name ?? siemName(target)) : siemName(target);
  return pipelines.length ? `${name} · ${pipelines.join(" + ")}` : name;
}
const missingNames = computed(() => PLATFORMS.filter((p) => props.missing.split(",").includes(p.id)).map((p) => p.name));

/** The output format the fence picks for a target spec, or "default" */
const formatOf = (spec: string) => formatFor(props.format, parseTarget(spec).target) ?? "default";

const SQL = new Set(["sqlite", "athena", "clickhouse", "databricks", "openobserve", "surreal_ql"]);
function languageOf(spec: string) {
  const target = parseTarget(spec).target;
  const format = formatOf(spec);
  if (/json|siem_rule|dsl/.test(format)) return "json";
  if (/ruler|elastalert|yaml/.test(format)) return "yaml";
  if (SQL.has(target)) return "sql";
  if (target === "kusto") return "kusto";
  return queryLanguageFor(target, format) ?? (/savedsearches/.test(format) ? "ini" : "splunk-spl");
}
const outputLanguage = computed(() => languageOf(active.value));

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
const builtInKey = (name: string, target = activeTarget.value.target) => `${target}:${name}`;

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
/** The first tab of the kind the fence asks to open, or the rule */
function initialTab(list: Tab[]) {
  const kinds = props.open === "filter" ? ["filter"] : props.open === "pipeline" ? ["page", "builtin"] : [];
  return list.find((t) => kinds.includes(t.kind))?.id ?? "rule";
}
const tab = ref(initialTab(tabs.value));
watch(tabs, (list) => {
  if (!list.some((t) => t.id === tab.value)) tab.value = "rule";
});
const current = computed(() => tabs.value.find((t) => t.id === tab.value) ?? tabs.value[0]);

async function loadBuiltIn(name: string) {
  const key = builtInKey(name);
  if (builtIns[key]) return;
  builtIns[key] = { yaml: "", original: "", skipped: [], error: "", loading: true };
  const result = await exportPipeline(activeTarget.value.target, name);
  builtIns[key] = {
    yaml: result.yaml.replace(/\n$/, ""),
    original: result.yaml.replace(/\n$/, ""),
    skipped: result.skipped,
    error: result.error,
    loading: false,
  };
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
function conversionInputs(spec = active.value) {
  const named: string[] = [];
  const yamls: string[] = [];
  const target = parseTarget(spec);
  for (const name of target.pipelines) {
    const b = builtIns[builtInKey(name, target.target)];
    if (b && !b.loading && b.yaml !== b.original) yamls.push(b.yaml);
    else named.push(name);
  }
  for (const i of pageFor(spec)) if (pageTexts.value[i].trim()) yamls.push(pageTexts.value[i]);
  if (hasYaml(scratch.value)) yamls.push(scratch.value);
  return { named, yamls };
}

// ── Conversion ────────────────────────────────────────────────
/** Conversions by target spec: the active one, or every one when stacked */
const outputs = reactive<Record<string, Conversion | undefined>>({});
const output = computed(() => outputs[active.value]);
const converting = ref(false);
const runs: Record<string, number> = {};

async function convertSpec(spec: string) {
  const { named, yamls } = conversionInputs(spec);
  const mine = (runs[spec] = (runs[spec] ?? 0) + 1);
  const result = await convertRule(rule.value, parseTarget(spec).target, named, yamls, activeFilters(), formatOf(spec));
  if (mine === runs[spec]) outputs[spec] = result;
}
async function convertActive() {
  converting.value = true;
  // One at a time: the converter runs in one worker
  for (const spec of props.stacked ? specs.value : [active.value]) await convertSpec(spec);
  converting.value = false;
}
const outputText = computed(() => output.value?.query ?? "");
function errorLine(conversion?: Conversion) {
  const lines = (conversion?.error ?? "").trim().split("\n").filter(Boolean);
  const line = (lines[lines.length - 1] ?? "").trim().replace(/^sigma\.exceptions\./, "");
  // Some backends list every known field in the message: keep the part that says what went wrong
  return line.length > 240 ? `${line.slice(0, 240)}…` : line;
}
const firstErrorLine = computed(() => errorLine(output.value));

/** Whether the output pane holds more query below its height cap */
const outputScroller = useTemplateRef<HTMLElement>("outputScroller");
const outputMore = ref(false);
function updateOutputFade() {
  const el = outputScroller.value;
  outputMore.value = !!el && el.scrollHeight - el.scrollTop - el.clientHeight > 4;
}
// The editor lays its text out after Vue renders it, so measure once it has
let targetSwitched = false;
watch(outputText, (now, before) => {
  nextTick(() => setTimeout(updateOutputFade, 100));
  // A new query for the same target settles in; the first one and a target switch just appear
  if (before && now && now !== before && !targetSwitched) settle(outputScroller.value);
  targetSwitched = false;
});
watch(active, () => (targetSwitched = true), { flush: "sync" });
// Stacked: each target's query settles in when a rule edit changes it
watch(
  () => specs.value.map((spec) => outputs[spec]?.query),
  (now, before) =>
    now.forEach((query, i) => {
      if (query && before?.[i] && query !== before[i]) settle(root.value?.querySelector(`[data-spec="${CSS.escape(specs.value[i])}"] .live-stacked-output`));
    }),
);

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

// The page's pipeline applies to the events too; target pipelines do not,
// because the sample events use the rule's own field names.
// Only pipelines for every target: one SIEM's query syntax means nothing to rsigma.
const sharedPipelines = computed(() => pagePipelines.flatMap((p, i) => (p.target ? [] : [pageTexts.value[i]])).filter((t) => t.trim()));
const evaluation = ref<RsigmaEvalResult | null>(null);
async function evaluate() {
  if (!tests.value.length) return;
  evaluation.value = await evaluateRule(rule.value, cleanEvents.value, sharedPipelines.value, activeFilters());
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
  "no-match": { label: "No match", graded: false, explain: "The rule does not match it." },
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
  base64: "base64-base64offset",
  base64offset: "base64-base64offset",
  utf16: "wide",
  utf16le: "wide",
  utf16be: "wide",
  wide: "wide",
};
const MODIFIERS = new Set([
  "all",
  "base64",
  "base64offset",
  "cased",
  "cidr",
  "contains",
  "endswith",
  "exists",
  "expand",
  "fieldref",
  "gt",
  "gte",
  "lt",
  "lte",
  "re",
  "startswith",
  "utf16",
  "utf16le",
  "utf16be",
  "wide",
  "windash",
]);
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
  return links.slice(0, 3);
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
  window.addEventListener("resize", updateOutputFade, { passive: true });
});
onBeforeUnmount(() => {
  observer?.disconnect();
  window.removeEventListener("resize", updateOutputFade);
});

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
watch(
  () =>
    Object.values(builtIns)
      .map((b) => b.yaml)
      .join("\0"),
  reconvert,
);
watch(active, () => {
  if (!props.stacked) outputs[active.value] = undefined;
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

// ── Open in Studio: a new workspace with this rule, its pipelines, filters and events ──
const route = useRoute();

/** This page and the heading above the example, "deeper/dcsync#allow-named-accounts" */
function origin(): string {
  const page = route.path.replace(/^.*?\/docs\/?/, "").replace(/\/$/, "");
  let section = "";
  if (root.value) {
    for (const h of document.querySelectorAll<HTMLElement>(".docs-prose h2[id], .docs-prose h3[id]")) {
      if (h.compareDocumentPosition(root.value) & Node.DOCUMENT_POSITION_FOLLOWING) section = h.id;
    }
  }
  return section ? `${page}#${section}` : page;
}

/**
 * Opens the example as the reader left it, in the same app (the converter
 * already started here stays warm): a workspace with the edited rule, the
 * pipelines and filters in use, the events with what the page expects of
 * them, and the output format. Edited built-in pipelines travel as YAML.
 */
const router = useRouter();
function openInStudio() {
  const { target } = activeTarget.value;
  const { named, yamls } = conversionInputs();
  const example: DocsExample = {
    title: ruleTitle.value,
    rule: rule.value + "\n",
    events: eventsText,
    replay: replayText,
    pipelines: yamls.map((yaml) => ({ yaml })),
    filters: activeFilters(),
    targets: [],
    format: props.format,
  };
  const seed = exampleSeed(example, origin(), named.length ? `${target}@${named.join("+")}` : target);
  useWorkspaceStore().workspaceFromExample(seed);
  router.push("/");
}

const wrongCount = computed(() => gradedCount.value - passing.value);
/** An exercise the reader hasn't solved yet. Blocks the page doesn't ask to be fixed never say so */
const unfinished = computed(
  () => props.asks && ((graded.value && !!evaluation.value && !evalError.value && !solved.value) || (!evalError.value && wrongRuns.value > 0)),
);
/** Replayed runs where the correlation alerts, or stays quiet, against the page's word */
const wrongRuns = ref(0);
const replayFailed = ref(false);
function onReplayGraded(wrong: number, failed: boolean) {
  wrongRuns.value = wrong;
  replayFailed.value = failed;
}
// Celebrate once per solve, when the reader's edit finishes an exercise. A rule
// that does not parse is not "unfinished" either, so errors are ruled out, and
// the delay lets the events and the replayed runs both catch up with the edit
let toSolve = false;
const celebrateIfSolved = useDebounceFn(() => {
  if (!toSolve || unfinished.value || !edited.value || evalError.value || replayFailed.value) return;
  toSolve = false;
  if (root.value) celebrate(root.value);
}, 700);
watch(
  () => [unfinished.value, evalError.value, replayFailed.value, evaluation.value],
  () => {
    if (unfinished.value) toSolve = true;
    else if (toSolve) celebrateIfSolved();
  },
);
const unfinishedText = computed(() => {
  const parts: string[] = [];
  if (graded.value && wrongCount.value) parts.push(`${wrongCount.value} event${wrongCount.value === 1 ? "" : "s"}`);
  if (wrongRuns.value) parts.push(`${wrongRuns.value} run${wrongRuns.value === 1 ? "" : "s"}`);
  const one = (graded.value ? wrongCount.value : 0) + wrongRuns.value === 1;
  return `Not finished: ${parts.join(" and ")} ${one ? "does" : "do"} not behave as expected yet.`;
});
const editorHeight = computed(() => `${Math.min(Math.max(original.split("\n").length, 8), 24) * 1.5 + 1.5}rem`);
</script>

<template>
  <div ref="root" class="not-prose my-6" data-test-id="live-detection">
    <div class="live rounded-xl border bg-card shadow-xs overflow-hidden">
      <!-- Header: title, actions -->
      <div class="flex items-center gap-2.5 border-b bg-muted/30 px-3 py-2">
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
            v-if="!tutorial"
            type="button"
            class="inline-flex items-center gap-1.5 rounded-md border bg-background px-2 py-1 text-xs font-medium shadow-xs transition-colors hover:border-primary/40 hover:text-primary"
            data-test-id="open-in-studio"
            @click="openInStudio"
          >
            <span class="hidden sm:inline">Open in Studio</span><span class="sr-only sm:hidden">Open in Studio</span> <ArrowUpRight class="size-3" />
          </button>
        </div>
      </div>

      <div class="grid" :class="stacked ? '' : 'lg:grid-cols-2 lg:divide-x'">
        <!-- Files: the rule and its pipelines -->
        <div class="flex min-w-0 flex-col">
          <div v-edge-fade class="live-tabs edge-fade flex items-center gap-0.5 overflow-x-auto border-b px-1.5 pt-1.5" role="tablist" data-test-id="live-tabs">
            <button
              v-for="t in tabs"
              :key="t.id"
              type="button"
              role="tab"
              :aria-selected="tab === t.id"
              class="inline-flex shrink-0 items-center gap-1.5 rounded-t-md border-b-2 px-2 py-1 text-xs transition-colors"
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
          <div
            v-if="current.kind === 'builtin' && currentBuiltIn && !currentBuiltIn.loading"
            class="border-b bg-violet-500/5 px-3 py-1 text-[11px] text-muted-foreground"
          >
            <template v-if="currentBuiltIn.error"> <CircleAlert class="inline size-3 text-destructive" /> {{ currentBuiltIn.error }} </template>
            <template v-else>
              Built into {{ siemName(activeTarget.target) }}. Your edits replace it for this example.
              <span v-if="currentBuiltIn.skipped.length" :title="currentBuiltIn.skipped.join(', ')">
                {{ currentBuiltIn.skipped.length }} Python-only {{ currentBuiltIn.skipped.length === 1 ? "step" : "steps" }} not shown.
              </span>
            </template>
          </div>
          <div
            v-edge-fade
            class="live-editor live-file edge-fade"
            :class="{ 'is-pipeline': current.kind !== 'rule', 'is-stacked': stacked }"
            :style="{ '--live-h': editorHeight }"
          >
            <div
              v-if="current.kind === 'builtin' && (!currentBuiltIn || currentBuiltIn.loading)"
              class="flex h-full min-h-24 items-center justify-center gap-2 text-xs text-muted-foreground"
            >
              <LoaderCircle class="size-3.5 animate-spin" /> Exporting {{ current.label }}
            </div>
            <PrismEditor
              v-else
              :key="`${active}:${tab}`"
              v-model="fileText"
              language="yaml"
              :enable-autocompletion="false"
              class="motion-fade h-full"
              @ready="onEditorReady"
            />
          </div>
        </div>

        <!-- Every target's query, one under another -->
        <div v-if="stacked" class="grid min-w-0 border-t bg-muted/30 sm:grid-cols-2" data-test-id="live-stacked">
          <div
            v-for="spec in specs"
            :key="spec"
            :data-spec="spec"
            class="min-w-0 border-b px-3 pt-2 pb-2.5 sm:odd:border-r sm:[&:last-child:nth-child(odd)]:col-span-2 sm:[&:last-child:nth-child(odd)]:border-r-0"
            data-test-id="live-output"
          >
            <div class="mb-1.5 flex items-center gap-1.5 text-xs font-medium">
              <SiemMark :spec="spec" />
              {{ label(spec) }}
            </div>
            <div v-if="!outputs[spec]" class="flex items-center gap-2 py-2 text-xs text-muted-foreground">
              <LoaderCircle v-if="visible" class="size-3.5 animate-spin" />
              {{ converterReady ? "Converting" : "Loading pySigma in your browser" }}
            </div>
            <div v-else-if="outputs[spec]!.error" class="font-mono text-xs text-destructive whitespace-pre-wrap dark:text-red-400">
              {{ errorLine(outputs[spec]) }}
            </div>
            <PrismEditor
              v-else
              :model-value="outputs[spec]!.query"
              :language="languageOf(spec)"
              read-only
              word-wrap
              :enable-autocompletion="false"
              class="live-stacked-output"
            />
          </div>
        </div>

        <!-- Output -->
        <div v-else class="min-w-0 border-t lg:border-t-0 bg-muted/30">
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
                <p
                  v-if="missingNames.length"
                  class="mt-1 w-0 min-w-full border-t px-2 pt-1.5 pb-1 text-xs text-muted-foreground text-pretty"
                  data-test-id="live-missing"
                >
                  No working query for {{ missingNames.join(", ") }}
                </p>
              </SelectContent>
            </Select>
            <span
              v-else
              class="flex h-7 items-center gap-1.5 rounded-md border border-input bg-background px-2 text-xs font-medium shadow-xs dark:bg-input/30"
              data-test-id="live-target"
            >
              <SiemMark :spec="active" />
              {{ label(active) }}
            </span>
            <span class="ml-auto pr-1 text-[11px] text-muted-foreground tabular-nums">
              <template v-if="converting && !converterReady">loading pySigma</template>
              <template v-else-if="converting">converting</template>
            </span>
          </div>
          <div class="relative">
            <div
              ref="outputScroller"
              class="live-editor live-output relative"
              :style="{ '--live-h': editorHeight }"
              data-test-id="live-output"
              @scroll.passive="updateOutputFade"
            >
              <div v-if="!output && visible" class="absolute inset-0 flex items-center justify-center gap-2 text-xs text-muted-foreground">
                <LoaderCircle class="size-3.5 animate-spin" />
                {{ converterReady ? "Installing backend" : "Loading pySigma in your browser" }}
              </div>
              <div v-else-if="output?.error" class="p-3 font-mono text-xs text-destructive whitespace-pre-wrap dark:text-red-400" data-test-id="live-error">
                {{ firstErrorLine }}
              </div>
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
            <!-- More query below the height cap: a fade at the bottom edge says so -->
            <div
              class="pointer-events-none absolute inset-x-0 bottom-0 h-10 bg-gradient-to-t from-card to-transparent transition-opacity"
              :class="outputMore ? 'opacity-100' : 'opacity-0'"
              aria-hidden="true"
            ></div>
          </div>
        </div>
      </div>

      <!-- Events -->
      <div v-if="tests.length" class="border-t" data-test-id="live-events">
        <div class="flex items-center gap-2 px-3 pt-2 pb-1">
          <ListChecks class="size-3.5 text-muted-foreground" />
          <span class="shrink-0 whitespace-nowrap text-xs font-medium">Test events</span>
          <!-- An unfinished exercise: a quiet ping that something is left to do -->
          <span v-if="unfinished" class="relative flex size-2" aria-hidden="true">
            <span class="absolute inline-flex size-full animate-ping rounded-full bg-orange-400 opacity-60 motion-reduce:animate-none"></span>
            <span class="relative inline-flex size-2 rounded-full bg-orange-500"></span>
          </span>
          <!-- Completion: how many events behave as the page expects; the raw match count on hover -->
          <div
            v-if="evaluation && !evalError"
            class="group/progress relative ml-auto flex items-center gap-2"
            :title="`${matchCount} of ${tests.length} events match`"
          >
            <span
              class="pointer-events-none text-[11px] text-muted-foreground tabular-nums opacity-0 transition-opacity group-hover/progress:opacity-100"
              data-test-id="live-match-count"
              >{{ matchCount }} of {{ tests.length }} match</span
            >
            <template v-if="graded">
              <!-- One mark per graded event: a tick when it behaves as expected -->
              <span
                class="inline-flex items-center gap-0.5"
                :class="solved ? 'text-muted-foreground' : 'text-orange-700 dark:text-orange-300'"
                data-test-id="live-pass-count"
                :data-solved="solved"
                aria-live="polite"
              >
                <template v-for="(t, i) in tests" :key="i">
                  <template v-if="t.expect !== undefined">
                    <CircleCheck
                      v-if="!VERDICT[verdict(i, t.expect)].wrong"
                      class="motion-pop size-3.5"
                      :class="solved ? 'text-emerald-700 dark:text-emerald-400' : 'text-muted-foreground'"
                      aria-hidden="true"
                    />
                    <TriangleAlert v-else class="motion-pop size-3.5" aria-hidden="true" />
                  </template>
                </template>
                <span class="sr-only">{{ passing }}/{{ gradedCount }} correct, as expected</span>
              </span>
            </template>
          </div>
          <span v-if="evalError" class="text-[11px] text-destructive truncate dark:text-red-400">{{ evalError }}</span>
        </div>
        <ul>
          <li v-for="({ event, expect, note }, i) in tests" :key="i" :data-match="matchByIndex.has(i) ? 'true' : 'false'" :data-verdict="verdict(i, expect)">
            <button
              type="button"
              class="group/row flex w-full items-start gap-2 px-3 py-1.5 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none"
              :aria-expanded="openRows.has(i)"
              :title="VERDICT[verdict(i, expect)].explain"
              @click="toggleRow(i)"
            >
              <ChevronRight class="mt-0.5 size-3 shrink-0 text-muted-foreground transition-transform" :class="openRows.has(i) ? 'rotate-90' : ''" />
              <!-- Phones put the verdict above the note, wider screens in a column of its own -->
              <span class="flex min-w-0 flex-1 flex-col gap-0.5 sm:flex-row sm:gap-2">
                <!-- Verdict: a shape and a word, so it reads without colour -->
                <span
                  v-if="verdict(i, expect) !== 'pending'"
                  :key="verdict(i, expect)"
                  class="motion-enter inline-flex shrink-0 items-center gap-1 sm:w-[6.5rem]"
                  :class="
                    VERDICT[verdict(i, expect)].wrong
                      ? 'font-semibold text-orange-700 dark:text-orange-300'
                      : verdict(i, expect) === 'ignored'
                        ? 'font-normal text-emerald-800 dark:text-emerald-300'
                        : 'font-normal text-muted-foreground'
                  "
                >
                  <TriangleAlert v-if="VERDICT[verdict(i, expect)].wrong" class="size-3.5 shrink-0" />
                  {{ VERDICT[verdict(i, expect)].label }}
                </span>
                <!-- What happens, in plain words, then the raw command it comes from -->
                <span class="flex min-w-0 flex-1 flex-col">
                  <span v-if="note" class="text-[11.5px] text-foreground/90">{{ note }}</span>
                  <code class="truncate bg-transparent p-0 font-mono text-[11px] text-muted-foreground group-hover/row:text-foreground/80">{{
                    summary(event)
                  }}</code>
                </span>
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
              <p class="mt-1.5 text-xs text-muted-foreground">Bold fields are the ones the rule reads.</p>
            </div>
          </li>
        </ul>
      </div>

      <LiveReplay
        v-if="replayText"
        :rule="rule"
        :replay="replayText"
        :pipelines="sharedPipelines"
        :filters="filtersInUse"
        :active="visible"
        @graded="onReplayGraded"
      />
      <Transition enter-active-class="motion-enter" leave-active-class="transition-opacity duration-150" leave-to-class="opacity-0">
        <p
          v-if="unfinished"
          class="flex items-center gap-1.5 border-t bg-orange-500/[0.06] px-3 py-1.5 text-xs font-medium text-orange-800 dark:text-orange-200"
          data-test-id="live-unfinished"
        >
          <TriangleAlert class="size-3.5 shrink-0" />
          {{ unfinishedText }}
        </p>
      </Transition>
    </div>

    <!-- Further reading: outside the box, quiet, and plainly off-site -->
    <p
      v-if="learn.length"
      class="mt-1 flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 px-0.5 text-xs leading-snug text-muted-foreground"
      data-test-id="live-learn"
    >
      <span>Sigma reference:</span>
      <a
        v-for="link in learn"
        :key="link.href"
        :href="link.href"
        target="_blank"
        rel="noopener"
        class="inline-flex items-baseline gap-0.5 decoration-muted-foreground/40 underline-offset-2 hover:text-foreground hover:underline"
        :title="`Opens ${link.href.replace('https://', '')} in a new tab`"
        >{{ link.label }}<ArrowUpRight class="size-2.5 self-center opacity-50" /><span class="sr-only"> (sigmahq.io, opens in a new tab)</span></a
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
  max-height: 22rem;
  overflow: auto;
}
/* Built-in pipelines run to hundreds of lines: cap them on phones too */
.live-file.is-pipeline {
  max-height: 24rem;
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
/* Content past an edge (v-edge-fade): the edge fades out */
.edge-fade {
  --fade-start: #000;
  --fade-end: #000;
  --fade-bottom: #000;
  mask-image:
    linear-gradient(to right, var(--fade-start), #000 1.5rem, #000 calc(100% - 3rem), var(--fade-end)),
    linear-gradient(to bottom, #000 calc(100% - 2.5rem), var(--fade-bottom));
  mask-composite: intersect;
}
.edge-fade[data-fade~="start"] {
  --fade-start: transparent;
}
.edge-fade[data-fade~="end"] {
  --fade-end: transparent;
}
.edge-fade[data-fade~="bottom"] {
  --fade-bottom: color-mix(in srgb, #000 15%, transparent);
}
/* Stacked: the rule spans the width at its own height */
@media (min-width: 64rem) {
  .live-editor.is-stacked {
    height: auto;
  }
}
/* The editor's own 0.5em wrapper margin plus panel padding left a blank line
   under short queries: keep one small gap, from the wrapper alone */
.live-editor :deep(.pce-wrapper),
.live-output :deep(.pce-wrapper) {
  margin-block: 0.4em;
}
.live-stacked-output :deep(.pce-wrapper) {
  margin-block: 0;
}
/* Editors sit on the block's own panels: the theme paints its background
   through --pce-bg, so clearing the variable lets the panel show edge to edge */
/* A converted query is often one long line, wrapped. The editor's active-line
   highlight then shades the whole query as a box inside the panel, so
   read-only outputs drop it */
.live-output :deep(.prism-code-editor),
.live-stacked-output :deep(.prism-code-editor) {
  --pce-bg-highlight: transparent;
}
.live-stacked-output :deep(.prism-code-editor) {
  --pce-bg: transparent;
  background: transparent;
  font-size: 13px;
}
.live-editor :deep(.prism-code-editor) {
  --pce-bg: transparent;
  height: 100%;
  background: transparent;
  font-size: 13px;
}
</style>
