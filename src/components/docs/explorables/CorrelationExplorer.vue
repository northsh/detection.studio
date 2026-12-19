<script setup lang="ts">
/**
 * A value_count correlation on a timeline: three sources of failed logons,
 * and the window, threshold and windowing that decide which ones alert.
 */
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSlider from "./ExSlider.vue";
import ExSegmented from "./ExSegmented.vue";
import { bestWindow, SOURCES, type Windowing } from "@/lib/explorables/correlation";

const span = ref(30);
const threshold = ref(10);
const windowing = ref<Windowing>("fixed");

/** The drawing uses real pixels, so text keeps its size from phones to desktops */
const box = ref<HTMLElement | null>(null);
const W = ref(640);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(([entry]) => (W.value = Math.max(300, Math.round(entry.contentRect.width))));
  if (box.value) observer.observe(box.value);
});
onBeforeUnmount(() => observer?.disconnect());
const X0 = 8;
const X1 = computed(() => W.value - 8);
const x = (t: number) => X0 + (t / 60) * (X1.value - X0);
const LANE_H = 86;
const TOP = 34;
const laneY = (i: number) => TOP + i * LANE_H;
const H = TOP + SOURCES.length * LANE_H + 8;

const lanes = computed(() =>
  SOURCES.map((s, i) => {
    const best = bestWindow(s.events, span.value, windowing.value);
    return { ...s, i, best, fires: best.count >= threshold.value };
  }),
);
const buckets = computed(() =>
  windowing.value === "fixed" ? Array.from({ length: Math.ceil(60 / span.value) + 1 }, (_, k) => k * span.value).filter((t) => t <= 60) : [],
);
/** One hue per account, spread by the golden angle so neighbours never look alike */
const USERS = [...new Set(SOURCES.flatMap((s) => s.events.map((e) => e.user)))];
const userHue = (user: string) => (USERS.indexOf(user) * 137.5 + 20) % 360;
const clock = (t: number) => `10:${String(Math.min(t, 59)).padStart(2, "0")}`;

const caught = computed(() => lanes.value.filter((l) => l.fires));
const burst = computed(() => lanes.value[0]);
</script>

<template>
  <Explorable title="Counting accounts per source" test-id="correlation-explorer">
    <template #controls>
      <ExSegmented
        v-model="windowing"
        :options="[
          { value: 'fixed', label: 'fixed buckets' },
          { value: 'sliding', label: 'sliding' },
        ]"
      />
      <ExSlider v-model="span" label="timespan" :min="5" :max="60" :step="5" :format="(v) => `${v}m`" />
      <ExSlider v-model="threshold" label="gte" :min="2" :max="15" />
    </template>

    <div ref="box" class="px-2 py-3 sm:px-4">
      <svg :viewBox="`0 0 ${W} ${H}`" class="h-auto w-full" role="img" aria-label="Failed logons over an hour from three source addresses">
        <!-- Time axis -->
        <g class="fill-muted-foreground" font-size="11" font-family="ui-monospace, monospace">
          <text v-for="t in [0, 15, 30, 45, 60]" :key="t" :x="x(t)" y="14" :text-anchor="t === 0 ? 'start' : t === 60 ? 'end' : 'middle'">
            {{ t === 60 ? "11:00" : clock(t) }}
          </text>
        </g>

        <!-- Fixed bucket boundaries -->
        <line
          v-for="t in buckets"
          :key="`b${t}`"
          :x1="x(t)"
          :x2="x(t)"
          :y1="22"
          :y2="H - 6"
          stroke="currentColor"
          class="text-primary"
          stroke-opacity="0.35"
          stroke-dasharray="3 4"
        />

        <g v-for="lane in lanes" :key="lane.ip">
          <!-- Lane label -->
          <text :x="X0" :y="laneY(lane.i) + 10" font-size="12" font-weight="600" class="fill-foreground" font-family="ui-monospace, monospace">
            {{ lane.ip }}
          </text>
          <text :x="X0" :y="laneY(lane.i) + 70" font-size="11" class="fill-muted-foreground">{{ lane.label }}</text>

          <!-- The busiest window -->
          <rect
            :x="x(Math.max(0, lane.best.from)) + 1"
            :y="laneY(lane.i) + 20"
            :width="Math.max(4, x(Math.min(60, lane.best.to)) - x(Math.max(0, lane.best.from)) - 2)"
            height="34"
            rx="8"
            class="transition-all duration-500"
            :class="lane.fires ? 'fill-rose-500/12 stroke-rose-500/50' : 'fill-primary/8 stroke-primary/25'"
          />
          <line :x1="X0" :x2="X1" :y1="laneY(lane.i) + 37" :y2="laneY(lane.i) + 37" stroke="currentColor" stroke-opacity="0.12" />

          <!-- Failed logons, coloured by account -->
          <circle
            v-for="(e, k) in lane.events"
            :key="k"
            :cx="x(e.t)"
            :cy="laneY(lane.i) + 37"
            r="4.75"
            :style="{ fill: `oklch(0.68 0.15 ${userHue(e.user)})` }"
            stroke="var(--background)"
            stroke-width="1.5"
          >
            <title>{{ clock(e.t) }} failed logon for {{ e.user }}</title>
          </circle>

          <!-- Verdict -->
          <g :transform="`translate(${X1}, ${laneY(lane.i) + 10})`">
            <text
              text-anchor="end"
              font-size="11"
              font-family="ui-monospace, monospace"
              :class="lane.fires ? 'fill-rose-600 dark:fill-rose-400' : 'fill-muted-foreground'"
            >
              {{ lane.best.count }} account{{ lane.best.count === 1 ? "" : "s" }} {{ lane.fires ? `≥ ${threshold}, alert` : `< ${threshold}` }}
            </text>
          </g>
        </g>
      </svg>
    </div>

    <template #caption>
      <template v-if="windowing === 'fixed' && !burst.fires && bestWindow(burst.events, span, 'sliding').count >= threshold">
        The burst from {{ burst.ip }} tries 12 accounts in 12 minutes, but it straddles a bucket boundary, so each bucket only sees part of it. Switch to a
        sliding window and the same data alerts.
      </template>
      <template v-else-if="caught.length === 0">Every source stays under {{ threshold }} distinct accounts in each {{ span }}-minute window.</template>
      <template v-else>
        {{ caught.map((c) => c.label).join(" and ") }} {{ caught.length === 1 ? "alerts" : "alert" }}.
        <template v-if="!lanes[1].fires"> The low-and-slow spray stays under the threshold until the timespan covers most of the hour.</template>
      </template>
      Each colour is one account, so the VPN gateway's repeated typos count as three accounts however many times they fail. The converted Splunk and ES|QL
      queries on this page count in fixed buckets.
    </template>
  </Explorable>
</template>
