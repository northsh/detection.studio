<script setup lang="ts">
/**
 * A scheduled rule against late events: each row is one event, from the time
 * it happened to the time it reached the SIEM. A row turns red when no run
 * that starts after its arrival still reaches back to its timestamp.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSlider from "./ExSlider.vue";
import { SAMPLE, SCENE, safeLookback, scheduleScene } from "@/lib/explorables/schedule";

const interval = ref(5);
const lookback = ref(5);

const scene = computed(() => scheduleScene(interval.value, lookback.value));
const rows = computed(() => scene.value.rows);
const missed = computed(() => rows.value.filter((r) => r.run === null).length);
const safe = computed(() => safeLookback(SAMPLE, interval.value));
const min = (v: number) => `${v} min`;
</script>

<template>
  <Explorable title="Late events against the look-back" test-id="schedule-explorer">
    <template #controls>
      <ExSlider v-model="interval" label="every" :min="1" :max="30" :format="min" />
      <ExSlider v-model="lookback" label="look-back" :min="1" :max="60" :format="min" />
    </template>

    <div class="overflow-x-auto px-4 py-4">
      <svg
        :viewBox="`0 0 ${scene.width} ${scene.height}`"
        class="w-full min-w-[480px] [font-kerning:none]"
        role="img"
        :aria-label="`${missed} of ${SAMPLE.length} events missed`"
      >
        <line
          v-for="r in scene.runs"
          :key="r"
          :x1="r"
          :x2="r"
          :y1="SCENE.top - 8"
          :y2="scene.height"
          class="text-muted-foreground"
          stroke="currentColor"
          stroke-opacity="0.18"
        />
        <g v-for="(r, i) in rows" :key="i" :class="r.run === null ? 'text-rose-600 dark:text-rose-400' : 'text-foreground'">
          <line
            :x1="r.x1"
            :x2="r.x2"
            :y1="r.y"
            :y2="r.y"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            :stroke-opacity="r.run === null ? 1 : 0.35"
          />
          <circle :cx="r.x1" :cy="r.y" r="3.5" fill="currentColor" />
          <template v-if="r.run !== null">
            <line
              :x1="scene.x(r.run - lookback)"
              :x2="scene.x(r.run)"
              :y1="r.y + 5"
              :y2="r.y + 5"
              class="text-primary"
              stroke="currentColor"
              stroke-opacity="0.5"
            />
            <circle :cx="scene.x(r.run)" :cy="r.y" r="2.5" class="text-primary" fill="currentColor" />
          </template>
        </g>
        <text
          v-for="(t, i) in scene.texts"
          :key="`t${i}`"
          :x="t.x"
          :y="t.y"
          :text-anchor="t.anchor"
          :font-size="t.size"
          fill="currentColor"
          :class="t.role === 'axis' ? 'text-muted-foreground' : 'text-rose-600 dark:text-rose-400'"
        >
          {{ t.text }}
        </text>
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
