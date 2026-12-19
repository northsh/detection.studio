<script setup lang="ts">
/**
 * Why a scheduled Splunk search over _time misses late events, and how an
 * _indextime window catches them. Two events, three runs every 15 minutes.
 */
import { computed, ref } from "vue";

const mode = ref<"time" | "index">("time");

const X0 = 70;
const PX = 13.5; // px per minute
const x = (min: number) => X0 + min * PX;
const LANE = { time: 64, index: 138 };
const RUNS = [15, 30, 45];
const EVENTS = [
  { id: "A", time: 5, index: 6, note: "on time" },
  { id: "B", time: 8, index: 37, note: "29 min late" },
];
/** Phone layout: time runs down the page, one column per timestamp */
const Y0 = 52;
const PY = 9; // px per minute
const y = (min: number) => Y0 + min * PY;
const COL = { time: 120, index: 210 };
const clock = (min: number) => `10:${String(min).padStart(2, "0")}`;

/** Which run sees which event, in the current mode. */
function seenBy(e: (typeof EVENTS)[number]): number | null {
  for (const run of RUNS) {
    if (e.index > run) continue; // not indexed yet when the search runs
    const t = mode.value === "time" ? e.time : e.index;
    if (t > run - 15 && t <= run) return run;
  }
  return null;
}
const outcome = computed(() => EVENTS.map((e) => ({ ...e, run: seenBy(e) })));
</script>

<template>
  <figure class="not-prose my-6 rounded-xl border bg-card overflow-hidden" data-test-id="ingest-lag">
    <div class="flex flex-wrap items-center gap-2 border-b px-3 py-2">
      <span class="text-sm font-medium">Search window, every 15 minutes</span>
      <div class="ml-auto flex items-center gap-0.5 rounded-md bg-muted p-0.5 text-xs font-medium" role="tablist">
        <button
          v-for="m in ['time', 'index'] as const"
          :key="m"
          type="button"
          role="tab"
          :aria-selected="mode === m"
          class="rounded px-2 py-0.5 font-mono transition-colors"
          :class="mode === m ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'"
          @click="mode = m"
        >
          {{ m === "time" ? "earliest=-15m" : "_index_earliest=-15m" }}
        </button>
      </div>
    </div>

    <!-- Phone: the same timeline turned on its side so the labels stay readable -->
    <svg viewBox="0 0 340 476" class="h-auto w-full text-foreground sm:hidden" role="img" aria-label="Timeline of two events and three scheduled searches">
      <g font-size="12" fill="currentColor" class="fill-muted-foreground" font-family="ui-monospace, monospace" text-anchor="middle">
        <text :x="COL.time" y="24">_time</text>
        <text :x="COL.index" y="24">_indextime</text>
      </g>
      <line :x1="COL.time" :x2="COL.time" :y1="y(0)" :y2="y(46)" stroke="currentColor" stroke-opacity="0.15" />
      <line :x1="COL.index" :x2="COL.index" :y1="y(0)" :y2="y(46)" stroke="currentColor" stroke-opacity="0.15" />

      <g font-size="11" class="fill-muted-foreground" font-family="ui-monospace, monospace">
        <text v-for="m in [0, 15, 30, 45]" :key="m" x="8" :y="y(m) + 4">{{ clock(m) }}</text>
      </g>

      <g v-for="run in RUNS" :key="run">
        <rect
          :x="(mode === 'time' ? COL.time : COL.index) - 24"
          :y="y(run - 15) + 2"
          width="48"
          :height="15 * PY - 4"
          rx="6"
          class="fill-primary/10 stroke-primary/30 transition-all duration-500"
        />
        <line x1="52" x2="332" :y1="y(run)" :y2="y(run)" stroke="currentColor" stroke-opacity="0.18" stroke-dasharray="2 4" />
        <text x="332" :y="y(run) - 6" text-anchor="end" font-size="11" class="fill-muted-foreground" font-family="ui-monospace, monospace">
          run {{ clock(run) }}
        </text>
      </g>

      <g v-for="e in outcome" :key="e.id">
        <path
          :d="`M ${COL.time} ${y(e.time)} C ${COL.time + 45} ${y(e.time)}, ${COL.index - 45} ${y(e.index)}, ${COL.index} ${y(e.index)}`"
          fill="none"
          stroke="currentColor"
          stroke-opacity="0.35"
          stroke-dasharray="3 3"
        />
        <circle :cx="COL.time" :cy="y(e.time)" r="6" :class="e.run ? 'fill-emerald-500' : 'fill-red-500'" class="transition-colors duration-500" />
        <circle :cx="COL.index" :cy="y(e.index)" r="6" :class="e.run ? 'fill-emerald-500' : 'fill-red-500'" class="transition-colors duration-500" />
        <text :x="COL.time - 32" :y="y(e.time) + 4" text-anchor="end" font-size="12" font-weight="600" fill="currentColor">{{ e.id }}</text>
        <text :x="COL.index + 14" :y="y(e.index) + 4" font-size="11" class="fill-muted-foreground">{{ e.note }}</text>
      </g>
    </svg>

    <svg viewBox="0 0 720 230" class="h-auto w-full text-foreground max-sm:hidden" role="img" aria-label="Timeline of two events and three scheduled searches">
      <!-- Lanes -->
      <g font-size="11" fill="currentColor">
        <text :x="8" :y="LANE.time + 4" class="fill-muted-foreground" font-family="ui-monospace, monospace">_time</text>
        <text :x="8" :y="LANE.index + 4" class="fill-muted-foreground" font-family="ui-monospace, monospace">_indextime</text>
      </g>
      <line :x1="X0" :x2="x(46)" :y1="LANE.time" :y2="LANE.time" stroke="currentColor" stroke-opacity="0.15" />
      <line :x1="X0" :x2="x(46)" :y1="LANE.index" :y2="LANE.index" stroke="currentColor" stroke-opacity="0.15" />

      <!-- Search windows on the lane the search filters by -->
      <g v-for="run in RUNS" :key="run">
        <rect
          :x="x(run - 15) + 2"
          :y="(mode === 'time' ? LANE.time : LANE.index) - 16"
          :width="15 * PX - 4"
          height="32"
          rx="6"
          class="fill-primary/10 stroke-primary/30 transition-all duration-500"
        />
        <line :x1="x(run)" :x2="x(run)" :y1="30" :y2="188" stroke="currentColor" stroke-opacity="0.18" stroke-dasharray="2 4" />
        <text :x="x(run)" y="206" text-anchor="middle" font-size="11" class="fill-muted-foreground" font-family="ui-monospace, monospace">
          run {{ clock(run) }}
        </text>
      </g>

      <!-- Time axis -->
      <g font-size="10" class="fill-muted-foreground" font-family="ui-monospace, monospace">
        <text v-for="m in [0, 15, 30, 45]" :key="m" :x="x(m)" y="22" text-anchor="middle">{{ clock(m) }}</text>
      </g>

      <!-- Events: when they happened, when Splunk indexed them -->
      <g v-for="e in outcome" :key="e.id">
        <path
          :d="`M ${x(e.time)} ${LANE.time} C ${x(e.time)} ${LANE.time + 40}, ${x(e.index)} ${LANE.index - 40}, ${x(e.index)} ${LANE.index}`"
          fill="none"
          stroke="currentColor"
          stroke-opacity="0.35"
          stroke-dasharray="3 3"
        />
        <circle :cx="x(e.time)" :cy="LANE.time" r="6" :class="e.run ? 'fill-emerald-500' : 'fill-red-500'" class="transition-colors duration-500" />
        <circle :cx="x(e.index)" :cy="LANE.index" r="6" :class="e.run ? 'fill-emerald-500' : 'fill-red-500'" class="transition-colors duration-500" />
        <text :x="x(e.time)" :y="LANE.time - 22" text-anchor="middle" font-size="11" font-weight="600" fill="currentColor">{{ e.id }}</text>
        <text :x="x(e.index) + 10" :y="LANE.index + 22" font-size="10" class="fill-muted-foreground">{{ e.note }}</text>
      </g>
    </svg>

    <figcaption class="grid gap-1 border-t px-3 py-2 text-xs sm:grid-cols-2">
      <span v-for="e in outcome" :key="e.id" class="flex items-center gap-1.5">
        <span class="size-2 rounded-full" :class="e.run ? 'bg-emerald-500' : 'bg-red-500'"></span>
        <span class="font-medium">{{ e.id }}</span>
        <span class="text-muted-foreground">
          {{ e.run ? `caught by the ${clock(e.run)} run` : "never searched: indexed after its _time window closed" }}
        </span>
      </span>
    </figcaption>
  </figure>
</template>
