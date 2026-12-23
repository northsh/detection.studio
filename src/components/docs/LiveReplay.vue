<script setup lang="ts">
/**
 * The correlation half of a live block: runs of events replayed through
 * rsigma's correlation engine, each with whether the count should alert
 * (src/lib/docsReplay.ts). The rule, pipelines and filters are the ones in
 * the block's editors, so changing a threshold or a group-by replays them.
 */
import { computed, reactive, ref, watch } from "vue";
import { useDebounceFn } from "@vueuse/core";
import { ChevronRight, TriangleAlert } from "lucide-vue-next";
import { correlateRule } from "@/lib/docsEngine";
import { duration, parseReplay } from "@/lib/docsReplay";
import type { RsigmaCorrelateResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";

const props = defineProps<{
  rule: string;
  /** The ```json replay fence */
  replay: string;
  pipelines: string[];
  filters: string[];
  /** The block is in view, so the engine may start */
  active: boolean;
}>();
/** How many runs behave unlike the page expects, once they have run */
const emit = defineEmits<{ graded: [wrong: number, failed: boolean] }>();

const runs = parseReplay(props.replay);
const results = ref<(RsigmaCorrelateResult | null)[]>([]);
let latest = 0;
async function replayAll() {
  if (!props.active) return;
  const mine = ++latest;
  const next: (RsigmaCorrelateResult | null)[] = [];
  for (const run of runs) next.push(await correlateRule(props.rule, run.events, props.pipelines, props.filters));
  if (mine === latest) results.value = next;
}
const again = useDebounceFn(replayAll, 300);
watch(() => props.active, replayAll, { immediate: true });
watch(() => JSON.stringify([props.rule, props.pipelines, props.filters]), again);

const error = computed(() => results.value.find((r) => r?.error)?.error ?? "");

interface Row {
  label: string;
  wrong: boolean;
  detail: string;
}
const rows = computed<Row[]>(() =>
  runs.map((run, i) => {
    const count = run.events.length;
    const size = `${count} event${count === 1 ? "" : "s"}${run.seconds ? ` over ${duration(run.seconds)}` : ""}`;
    const result = results.value[i];
    if (!result || result.error) return { label: "", wrong: false, detail: size };
    const first = result.correlations[0];
    const matched = new Set(result.detections.map((d) => d.index)).size;
    const label = first ? (run.alert ? "Alerts" : "False alert") : run.alert ? "Missed" : "Stays quiet";
    const detail = first ? `${size}, alerts on event ${first.index + 1}` : `${size}, ${matched === count ? "all" : matched || "none"} counted`;
    return { label, wrong: !!first !== run.alert, detail };
  }),
);
const wrong = computed(() => rows.value.filter((r) => r.wrong).length);
watch([wrong, error], ([n, message]) => emit("graded", n, !!message), { immediate: true });

const open = reactive(new Set<number>());
const toggle = (i: number) => (open.has(i) ? open.delete(i) : open.add(i));

const SHOWN = 4;
/** "+3s", "+2m", "+4h" */
const offset = (s: number) => (s >= 3600 ? `+${Math.round(s / 360) / 10}h` : s >= 60 ? `+${Math.round(s / 6) / 10}m` : `+${s}s`);
/** The first events of a run, with the time since it started */
function shown(i: number) {
  const { events } = runs[i];
  const start = Date.parse(String(events[0]["@timestamp"]));
  return events.slice(0, SHOWN).map((event) => {
    const { "@timestamp": time, ...fields } = event;
    return {
      at: offset((Date.parse(String(time)) - start) / 1000),
      fields: Object.entries(fields).map(([key, value]) => ({ key, value: typeof value === "string" ? value : JSON.stringify(value) })),
    };
  });
}
/** The group the first alert was raised for, "IpAddress 203.0.113.5" */
const group = (i: number) => (results.value[i]?.correlations[0]?.group_key ?? []).map(([field, value]) => ({ field, value }));
</script>

<template>
  <div class="border-t" data-test-id="live-replay">
    <div class="flex items-center gap-2 px-3 pt-2 pb-1 text-xs">
      <span class="shrink-0 font-medium">Replayed runs</span>
      <span class="truncate text-[11px] text-muted-foreground">whether the correlation alerts</span>
      <span v-if="error" class="ml-auto truncate text-[11px] text-destructive dark:text-red-400" :title="error">{{ error }}</span>
    </div>
    <ul>
      <li v-for="(run, i) in runs" :key="i" :data-wrong="rows[i].wrong" data-test-id="live-run">
        <button
          type="button"
          class="flex w-full items-start gap-2 px-3 py-1.5 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none"
          :aria-expanded="open.has(i)"
          @click="toggle(i)"
        >
          <ChevronRight class="mt-0.5 size-3 shrink-0 text-muted-foreground transition-transform" :class="open.has(i) ? 'rotate-90' : ''" />
          <span class="flex min-w-0 flex-1 flex-col gap-0.5 sm:flex-row sm:gap-2">
            <span
              v-if="rows[i].label"
              :key="rows[i].label"
              class="motion-enter inline-flex shrink-0 items-center gap-1 sm:w-[6.5rem]"
              :class="rows[i].wrong ? 'font-semibold text-orange-700 dark:text-orange-300' : 'text-muted-foreground'"
            >
              <TriangleAlert v-if="rows[i].wrong" class="size-3.5 shrink-0" />
              {{ rows[i].label }}
            </span>
            <span class="flex min-w-0 flex-1 flex-col">
              <span class="text-[11.5px] text-foreground/90">{{ run.note }}</span>
              <span class="text-[11px] text-muted-foreground tabular-nums">{{ rows[i].detail }}</span>
            </span>
          </span>
        </button>
        <div v-if="open.has(i)" class="mx-3 mb-2 ml-8 rounded-md border bg-muted/30 px-3 py-2 text-xs" data-test-id="live-run-detail">
          <p class="mb-1.5 text-muted-foreground">
            {{ run.alert ? "The correlation should alert." : "The correlation should stay quiet." }}
            <template v-if="group(i).length">
              It alerted for
              <template v-for="(g, n) in group(i)" :key="g.field"
                ><template v-if="n">, </template><code class="font-mono text-[11px] text-foreground">{{ g.field }} {{ g.value }}</code></template
              >.
            </template>
          </p>
          <dl class="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-[11.5px]">
            <template v-for="(e, n) in shown(i)" :key="n">
              <dt class="text-muted-foreground tabular-nums">{{ e.at }}</dt>
              <dd class="flex flex-wrap gap-x-3 font-mono">
                <span v-for="f in e.fields" :key="f.key" class="break-all"
                  ><span class="text-muted-foreground">{{ f.key }}</span> {{ f.value }}</span
                >
              </dd>
            </template>
          </dl>
          <p v-if="run.events.length > SHOWN" class="mt-1.5 text-muted-foreground">And {{ run.events.length - SHOWN }} more.</p>
        </div>
      </li>
    </ul>
  </div>
</template>
