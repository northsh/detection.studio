<script setup lang="ts">
/**
 * An editable Sigma rule in the docs, converted live for a few targets and
 * tested against sample events. Uses the docs' shared converter and rsigma
 * engine (lib/docsEngine), which start when the first example scrolls in.
 */
import { computed, onBeforeUnmount, onMounted, ref, useTemplateRef, watch } from "vue";
import { useDebounceFn } from "@vueuse/core";
import { ArrowUpRight, Check, FlaskConical, LoaderCircle, RotateCcw, X } from "lucide-vue-next";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import SigmaLogo from "@/images/sigma.svg?component";
import SiemMark from "./SiemMark.vue";
import PrismEditor from "@/components/PrismEditor.vue";
import { converterReady, convertRule, evaluateRule, parseTarget, warmUp, type Conversion } from "@/lib/docsEngine";
import { supportedSiems } from "@/types/SIEMs";
import { encodeSharePayload } from "@/stores/ShareStore";
import type { RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";

const props = withDefaults(
  defineProps<{
    /** base64 UTF-8 of the rule YAML (from the markdown fence) */
    rule: string;
    events?: string;
    pipeline?: string;
    /** Comma-separated target specs: "splunk,kusto@microsoft_xdr" */
    targets?: string;
    title?: string;
  }>(),
  { events: "", pipeline: "", targets: "splunk,esql,kusto@microsoft_xdr", title: "" },
);

const fromB64 = (s: string) => (s ? new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0))) : "");

const original = fromB64(props.rule).replace(/\n$/, "");
const rule = ref(original);
const eventsText = fromB64(props.events);
const pipelineYaml = fromB64(props.pipeline);
const edited = computed(() => rule.value !== original);

const specs = computed(() => props.targets.split(",").map((s) => s.trim()).filter(Boolean));
const active = ref(specs.value[0] ?? "splunk");

function label(spec: string) {
  const { target, pipelines } = parseTarget(spec);
  const name = supportedSiems.find((s) => s.id === target)?.name ?? target;
  return pipelines.length ? `${name} · ${pipelines.join(" + ")}` : name;
}

const SQL = new Set(["sqlite", "athena", "clickhouse", "databricks", "openobserve", "surreal_ql"]);
const outputLanguage = computed(() => {
  const target = parseTarget(active.value).target;
  if (SQL.has(target)) return "sql";
  if (target === "kusto") return "kusto";
  return "splunk-spl";
});

const ruleTitle = computed(() => props.title || /^title:\s*(.+)$/m.exec(rule.value)?.[1]?.trim() || "Detection");

// ── Conversion ────────────────────────────────────────────────
const results = ref<Record<string, Conversion | undefined>>({});
const converting = ref(false);
let run = 0;

async function convertActive() {
  const spec = active.value;
  const text = rule.value;
  const mine = ++run;
  converting.value = true;
  const result = await convertRule(text, spec, pipelineYaml);
  if (mine !== run) return;
  results.value = { ...results.value, [spec]: result };
  converting.value = false;
}
const output = computed(() => results.value[active.value]);
const outputText = computed(() => output.value?.query ?? "");
const firstErrorLine = computed(() => {
  const error = output.value?.error ?? "";
  const lines = error.trim().split("\n").filter(Boolean);
  return lines[lines.length - 1] ?? "";
});

// ── Evaluation against the events ─────────────────────────────
const evaluation = ref<RsigmaEvalResult | null>(null);
async function evaluate() {
  if (!eventsText) return;
  evaluation.value = await evaluateRule(rule.value, eventsText);
}

const events = computed<Record<string, unknown>[]>(() => {
  if (!eventsText) return [];
  try {
    const parsed = JSON.parse(eventsText);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return eventsText
      .split("\n")
      .filter((l) => l.trim())
      .flatMap((l) => {
        try {
          return [JSON.parse(l)];
        } catch {
          return [];
        }
      });
  }
});
const matchByIndex = computed(() => new Map((evaluation.value?.matches ?? []).map((m) => [m.index, m])));
const matchCount = computed(() => evaluation.value?.matches.length ?? 0);
const evalError = computed(() => evaluation.value?.error ?? "");

/** One line per event: its most telling fields first. */
function summary(event: Record<string, unknown>) {
  const preferred = ["CommandLine", "ScriptBlockText", "eventName", "TargetObject", "QueryName", "cs-uri-query", "message"];
  const key = preferred.find((k) => k in event);
  const text = key ? String(event[key]) : JSON.stringify(event);
  return text.length > 140 ? text.slice(0, 140) + "…" : text;
}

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

const update = useDebounceFn(() => {
  convertActive();
  evaluate();
}, 300);
watch(rule, update);
watch(active, () => {
  if (!results.value[active.value]) convertActive();
});
watch(visible, (v) => {
  if (v) {
    convertActive();
    evaluate();
  }
});

function reset() {
  rule.value = original;
}

// ── Open in Studio: a new workspace with this rule ─────────────
function openInStudio() {
  const id = crypto.randomUUID();
  const { target, pipelines } = parseTarget(active.value);
  const files = [{ id, name: ruleTitle.value.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "") || "rule", content: rule.value + "\n", type: "sigma" }];
  if (pipelineYaml) files.push({ id: crypto.randomUUID(), name: "docs_pipeline", content: pipelineYaml, type: "pipeline" });
  const payload = encodeSharePayload({
    workspace: {
      id: crypto.randomUUID(),
      name: ruleTitle.value,
      plan: "free",
      sigmaState: { selected_siem: target, selected_pipelines: pipelines, active_sigma_rule_file_id: id },
      fileState: { files, openFiles: [id], currentlyOpenFileId: id },
    },
    timestamp: Date.now(),
    version: "1.0",
  });
  window.location.href = `/#${payload}`;
}

const editorHeight = computed(() => `${Math.min(Math.max(original.split("\n").length, 6), 24) * 1.5 + 1.5}rem`);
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
      <!-- Rule -->
      <div class="min-w-0 pt-1.5">
        <div class="live-editor" :style="{ '--live-h': editorHeight }">
          <PrismEditor v-model="rule" language="yaml" :enable-autocompletion="false" class="h-full" />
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
        <div v-if="pipelineYaml" class="border-t px-3 py-1.5 text-[11px] text-muted-foreground">
          With the pipeline below this example.
        </div>
      </div>
    </div>

    <!-- Events -->
    <div v-if="events.length" class="border-t" data-test-id="live-events">
      <div class="flex items-center gap-2 px-3 pt-2 pb-1">
        <FlaskConical class="size-3.5 text-emerald-600 dark:text-emerald-400" />
        <span class="text-xs font-medium">Test events</span>
        <span
          v-if="evaluation && !evalError"
          class="rounded-full px-1.5 py-px text-[11px] font-medium tabular-nums"
          :class="matchCount ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400' : 'bg-muted text-muted-foreground'"
          data-test-id="live-match-count"
        >
          {{ matchCount }} of {{ events.length }} match
        </span>
        <span v-if="evalError" class="text-[11px] text-destructive truncate">{{ evalError }}</span>
      </div>
      <ul class="pb-1">
        <li
          v-for="(event, i) in events"
          :key="i"
          class="flex items-center gap-2 px-3 py-1 text-xs"
          :data-match="matchByIndex.has(i) ? 'true' : 'false'"
        >
          <span
            class="flex size-4 shrink-0 items-center justify-center rounded-full"
            :class="matchByIndex.has(i) ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-muted text-muted-foreground'"
          >
            <Check v-if="matchByIndex.has(i)" class="size-3" />
            <X v-else class="size-3" />
          </span>
          <code class="truncate font-mono text-[12px]" :title="JSON.stringify(event, null, 2)">{{ summary(event) }}</code>
          <span v-if="matchByIndex.get(i)" class="ml-auto hidden sm:flex gap-1">
            <span
              v-for="sel in matchByIndex.get(i)!.matched_rules[0]?.matched_selections ?? []"
              :key="sel"
              class="rounded bg-primary/10 px-1.5 py-px font-mono text-[10px] text-primary"
            >{{ sel }}</span>
          </span>
        </li>
      </ul>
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
.live-editor :deep(.prism-code-editor) {
  height: 100%;
  background: transparent;
  font-size: 13px;
}
</style>
