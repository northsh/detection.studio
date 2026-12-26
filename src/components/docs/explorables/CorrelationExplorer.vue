<script setup lang="ts">
/**
 * A value_count correlation on a timeline: three sources of failed logons,
 * and the window, threshold and windowing that decide which ones alert. The
 * drawing is a scene (lib/explorables/correlation.ts), checked in its tests.
 */
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSlider from "./ExSlider.vue";
import ExSegmented from "./ExSegmented.vue";
import { bestWindow, clock, correlationScene, MIN_WIDTH, SOURCES, type Windowing } from "@/lib/explorables/correlation";

const span = ref(30);
const threshold = ref(10);
const windowing = ref<Windowing>("fixed");

/** The drawing uses real pixels, so text keeps its size from phones to desktops */
const box = ref<HTMLElement | null>(null);
const W = ref(640);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(([entry]) => (W.value = Math.max(MIN_WIDTH, Math.round(entry.contentRect.width))));
  if (box.value) observer.observe(box.value);
});
onBeforeUnmount(() => observer?.disconnect());
const scene = computed(() => correlationScene(W.value, span.value, threshold.value, windowing.value));
const lanes = computed(() => scene.value.lanes);
/** One hue per account, spread by the golden angle so neighbours never look alike */
const USERS = [...new Set(SOURCES.flatMap((s) => s.events.map((e) => e.user)))];
const userHue = (user: string) => (USERS.indexOf(user) * 137.5 + 20) % 360;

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
      <svg
        :viewBox="`0 0 ${scene.width} ${scene.height}`"
        class="h-auto w-full [font-kerning:none]"
        role="img"
        aria-label="Failed logons over an hour from three source addresses"
      >
        <!-- Fixed bucket boundaries -->
        <line
          v-for="b in scene.buckets"
          :key="`b${b}`"
          :x1="b"
          :x2="b"
          :y1="22"
          :y2="scene.height - 6"
          stroke="currentColor"
          class="text-primary"
          stroke-opacity="0.35"
          stroke-dasharray="3 4"
        />

        <g v-for="lane in lanes" :key="lane.ip">
          <!-- The busiest window -->
          <rect
            v-bind="lane.window"
            rx="8"
            class="transition-all duration-500"
            :class="lane.fires ? 'fill-rose-500/12 stroke-rose-500/50' : 'fill-primary/8 stroke-primary/25'"
          />
          <line x1="8" :x2="scene.width - 8" :y1="lane.y" :y2="lane.y" stroke="currentColor" stroke-opacity="0.12" />

          <!-- Failed logons, coloured by account -->
          <circle
            v-for="(d, k) in lane.dots"
            :key="k"
            :cx="d.x"
            :cy="lane.y"
            r="4.75"
            :style="{ fill: `oklch(0.68 0.15 ${userHue(d.user)})` }"
            stroke="var(--background)"
            stroke-width="1.5"
          >
            <title>{{ clock(d.t) }} failed logon for {{ d.user }}</title>
          </circle>
        </g>

        <text
          v-for="(t, i) in scene.texts"
          :key="`t${i}`"
          :x="t.x"
          :y="t.y"
          :text-anchor="t.anchor"
          :font-size="t.size"
          :font-weight="t.weight"
          :font-family="t.mono ? 'ui-monospace, monospace' : undefined"
          :class="t.fires ? 'fill-rose-600 dark:fill-rose-400' : t.role === 'source' ? 'fill-foreground' : 'fill-muted-foreground'"
        >
          {{ t.text }}
        </text>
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
