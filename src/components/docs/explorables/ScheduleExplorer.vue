<script setup lang="ts">
/**
 * A scheduled rule against late events: each row is one event, from the time
 * it happened to the time it reached the SIEM. A row turns red when no run
 * that starts after its arrival still reaches back to its timestamp.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSlider from "./ExSlider.vue";
import { SAMPLE, runThatFinds, safeLookback } from "@/lib/explorables/schedule";

const interval = ref(5);
const lookback = ref(5);

const SPAN = 90;
const W = 600;
const ROW = 16;
const TOP = 22;
const x = (m: number) => (m / SPAN) * W;

const runs = computed(() => Array.from({ length: Math.floor(SPAN / interval.value) + 1 }, (_, i) => i * interval.value));
const rows = computed(() => SAMPLE.map((e, i) => ({ ...e, y: TOP + i * ROW, run: runThatFinds(e, interval.value, lookback.value) })));
const missed = computed(() => rows.value.filter((r) => r.run === null).length);
const safe = computed(() => safeLookback(SAMPLE, interval.value));
const H = TOP + SAMPLE.length * ROW + 6;
const min = (v: number) => `${v} min`;
</script>

<template>
  <Explorable title="Late events against the look-back" test-id="schedule-explorer">
    <template #controls>
      <ExSlider v-model="interval" label="every" :min="1" :max="30" :format="min" />
      <ExSlider v-model="lookback" label="look-back" :min="1" :max="60" :format="min" />
    </template>

    <div class="overflow-x-auto px-4 py-4">
      <svg :viewBox="`0 0 ${W} ${H}`" class="w-full min-w-[480px]" role="img" :aria-label="`${missed} of ${SAMPLE.length} events missed`">
        <g class="text-muted-foreground">
          <line v-for="r in runs" :key="r" :x1="x(r)" :x2="x(r)" :y1="TOP - 8" :y2="H" stroke="currentColor" stroke-opacity="0.18" />
          <text
            v-for="t in [0, 30, 60, 90]"
            :key="t"
            :x="Math.min(x(t), W - 2)"
            y="10"
            font-size="10"
            fill="currentColor"
            :text-anchor="t === 90 ? 'end' : 'start'"
          >
            {{ t }} min
          </text>
        </g>
        <g v-for="(r, i) in rows" :key="i" :class="r.run === null ? 'text-rose-600 dark:text-rose-400' : 'text-foreground'">
          <line
            :x1="x(r.at)"
            :x2="x(r.at + r.lag)"
            :y1="r.y"
            :y2="r.y"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            :stroke-opacity="r.run === null ? 1 : 0.35"
          />
          <circle :cx="x(r.at)" :cy="r.y" r="3.5" fill="currentColor" />
          <template v-if="r.run !== null">
            <line :x1="x(r.run - lookback)" :x2="x(r.run)" :y1="r.y + 5" :y2="r.y + 5" class="text-primary" stroke="currentColor" stroke-opacity="0.5" />
            <circle :cx="x(r.run)" :cy="r.y" r="2.5" class="text-primary" fill="currentColor" />
          </template>
          <text
            v-else
            :x="Math.min(x(r.at + r.lag) + 6, W - 2)"
            :y="r.y + 3.5"
            font-size="10"
            fill="currentColor"
            :text-anchor="x(r.at + r.lag) + 60 > W ? 'end' : 'start'"
          >
            missed, {{ r.lag }} min late
          </text>
        </g>
      </svg>
    </div>

    <template #caption>
      Each dot is an event, its line runs to its arrival, and the bar under it is the window of the run that finds it.
      <template v-if="missed">
        {{ missed }} of {{ SAMPLE.length }} events arrive after every run that covers them. A look-back of {{ safe }} minutes (the interval plus the worst lag)
        catches all of them.
      </template>
      <template v-else> Every event is found. The look-back of {{ lookback }} minutes covers the {{ safe - interval }} minute worst lag.</template>
    </template>
  </Explorable>
</template>
