<script setup lang="ts">
/**
 * Loki label cardinality: pick the fields that become stream labels and see
 * the stream count against the tenant's default limit, and how thinly the
 * tenant's lines are spread across those streams.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import { FIELDS, LINES_PER_HOUR, STREAM_LIMIT, linesPerStreamHour, streams } from "@/lib/explorables/lokiLabels";

const labels = ref<string[]>(["service_name", "host", "env"]);
const toggle = (name: string) => (labels.value = labels.value.includes(name) ? labels.value.filter((l) => l !== name) : [...labels.value, name]);

const count = computed(() => streams(labels.value));
const perStream = computed(() => linesPerStreamHour(labels.value));
const over = computed(() => count.value > STREAM_LIMIT);
const misplaced = computed(() => FIELDS.filter((f) => labels.value.includes(f.name) && f.home !== "label"));

// Log scale from 1 stream to 100 million
const MAX_LOG = 8;
const pos = (n: number) => `${(Math.log10(Math.max(n, 1)) / MAX_LOG) * 100}%`;
const fmt = (n: number) => (n >= 1e6 ? `${+(n / 1e6).toFixed(1)} million` : n >= 1 ? Math.round(n).toLocaleString("en-GB") : n.toFixed(2));
const HOME: Record<string, string> = { label: "stream label", metadata: "structured metadata", line: "the log line" };
</script>

<template>
  <Explorable title="Labels and stream count" test-id="loki-label-explorer">
    <div class="space-y-4 px-4 py-4 text-xs">
      <div class="flex flex-wrap gap-1.5" role="group" aria-label="Fields promoted to stream labels">
        <button
          v-for="f in FIELDS"
          :key="f.name"
          type="button"
          :aria-pressed="labels.includes(f.name)"
          class="rounded-md border px-2 py-1 font-mono text-[11px] transition-colors"
          :class="labels.includes(f.name) ? 'border-foreground/30 bg-foreground/5 text-foreground' : 'text-muted-foreground hover:text-foreground'"
          @click="toggle(f.name)"
        >
          {{ f.name }} <span class="text-muted-foreground tabular-nums">{{ f.values.toLocaleString("en-GB") }}</span>
        </button>
      </div>

      <div>
        <div class="mb-1 flex items-baseline justify-between gap-3">
          <span class="text-sm font-semibold tabular-nums" :class="over ? 'text-rose-600 dark:text-rose-400' : ''" data-test-id="loki-streams"
            >{{ fmt(count) }} {{ count === 1 ? "stream" : "streams" }}</span
          >
          <span class="text-muted-foreground tabular-nums">{{ fmt(perStream) }} lines per stream an hour</span>
        </div>
        <div class="relative h-4 rounded-sm bg-muted">
          <div
            class="h-full rounded-sm transition-[width,background-color] duration-300 ease-out"
            :class="over ? 'bg-rose-500/80' : 'bg-foreground/25'"
            :style="{ width: pos(count) }"
          ></div>
          <div class="absolute inset-y-[-3px] w-px bg-foreground/70" :style="{ left: pos(STREAM_LIMIT) }" aria-hidden="true"></div>
        </div>
        <div class="relative mt-1 h-4 font-mono text-[10px] text-muted-foreground">
          <span class="absolute -translate-x-1/2" :style="{ left: pos(STREAM_LIMIT) }">5,000 default limit</span>
        </div>
      </div>
    </div>

    <template #caption>
      A tenant writing {{ fmt(LINES_PER_HOUR) }} lines an hour, with each label's distinct values in a day.
      <template v-if="over">
        Loki refuses lines for new streams once a tenant passes <span class="font-mono">max_global_streams_per_user</span>, 5,000 by default, so raising the
        limit moves the cost to the index and to chunks that flush far below the 1.5 MB <span class="font-mono">chunk_target_size</span> once a stream sits idle
        for 30 minutes.
      </template>
      <template v-else> The stream count stays under the default limit of 5,000 active streams per tenant. </template>
      <template v-if="misplaced.length"> Move {{ misplaced.map((f) => `${f.name} to ${HOME[f.home]}`).join(", ") }}. </template>
    </template>
  </Explorable>
</template>
