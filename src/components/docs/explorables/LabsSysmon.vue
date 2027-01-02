<script setup lang="ts">
/** Sysmon configurations by what they log in an hour and how many tests stay matched, with the chosen one's events below. */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import { SYSMON, SYSMON_EVENTS } from "@/lib/explorables/labs";

const chosen = ref("labs");
const setup = computed(() => SYSMON.find((s) => s.id === chosen.value)!);
const nf = (n: number) => n.toLocaleString("en-GB");

// Events an hour on a log scale, tests on a plain one
const X = [500, 200_000];
const Y = [1000, 1300];
const x = (n: number) => ((Math.log(n) - Math.log(X[0])) / (Math.log(X[1]) - Math.log(X[0]))) * 100;
const y = (n: number) => ((n - Y[0]) / (Y[1] - Y[0])) * 100;
const TICKS = [
  { at: 1000, label: "1,000" },
  { at: 10_000, label: "10,000" },
  { at: 100_000, label: "100,000" },
];

const events = computed(() =>
  Object.entries(setup.value.events)
    .map(([id, count]) => ({ id: Number(id), count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6),
);
/** One scale for every configuration, so the bars shrink as the choice gets quieter */
const width = (n: number) => `${(Math.log10(n + 1) / 5) * 100}%`;
</script>

<template>
  <Explorable title="Volume and tests matched" test-id="labs-sysmon">
    <div class="grid gap-x-6 gap-y-5 p-4 sm:grid-cols-[minmax(0,1fr)_17rem]">
      <div>
        <div class="text-xs text-muted-foreground">Tests matched</div>
        <div class="relative mt-2 mr-3 mb-9 ml-10 h-56 border-b border-l">
          <template v-for="t in [1000, 1100, 1200, 1300]" :key="t">
            <span class="absolute right-full mr-2 translate-y-1/2 text-xs text-muted-foreground tabular-nums" :style="{ bottom: `${y(t)}%` }">{{ nf(t) }}</span>
            <span class="absolute inset-x-0 h-px bg-border" :style="{ bottom: `${y(t)}%` }"></span>
          </template>
          <span
            v-for="t in TICKS"
            :key="t.at"
            class="absolute top-full mt-1.5 -translate-x-1/2 text-xs text-muted-foreground tabular-nums"
            :style="{ left: `${x(t.at)}%` }"
            >{{ t.label }}</span
          >
          <button
            v-for="(s, i) in SYSMON"
            :key="s.id"
            type="button"
            class="absolute grid size-6 -translate-x-1/2 translate-y-1/2 place-items-center rounded-full text-xs font-semibold tabular-nums shadow-xs transition-colors"
            :class="s.id === chosen ? 'z-10 bg-primary text-primary-foreground' : 'border bg-background hover:border-primary'"
            :style="{ left: `${x(s.volume)}%`, bottom: `${y(s.tests)}%` }"
            :aria-label="s.name"
            :aria-pressed="s.id === chosen"
            @click="chosen = s.id"
          >
            {{ i + 1 }}
          </button>
          <span class="absolute top-full right-0 mt-5 text-xs text-muted-foreground">Events an hour</span>
        </div>
      </div>
      <div class="flex flex-col gap-0.5" role="radiogroup" aria-label="Configuration">
        <button
          v-for="(s, i) in SYSMON"
          :key="s.id"
          type="button"
          role="radio"
          :aria-checked="s.id === chosen"
          class="grid grid-cols-[1rem_minmax(0,1fr)] gap-x-2 rounded-lg px-2 py-1.5 text-left"
          :class="s.id === chosen ? 'bg-muted' : 'hover:bg-muted/60'"
          @click="chosen = s.id"
        >
          <span class="text-sm text-muted-foreground tabular-nums">{{ i + 1 }}</span>
          <span>
            <span class="block text-sm font-medium">{{ s.name }}</span>
            <span class="block text-xs text-muted-foreground tabular-nums">{{ nf(s.volume) }} an hour, {{ nf(s.tests) }} tests</span>
          </span>
        </button>
      </div>
    </div>
    <div class="border-t px-4 py-4">
      <div class="mb-3 text-sm font-medium">Loudest events with {{ setup.name }}</div>
      <div class="flex flex-col gap-2">
        <div
          v-for="e in events"
          :key="e.id"
          class="grid grid-cols-[minmax(0,1fr)_4rem] items-center gap-x-3 gap-y-1 text-sm sm:grid-cols-[15rem_minmax(0,1fr)_4rem]"
        >
          <span
            ><span class="inline-block w-6 text-muted-foreground tabular-nums">{{ e.id }}</span
            >{{ SYSMON_EVENTS[e.id] }}</span
          >
          <span class="h-4 overflow-hidden rounded bg-muted max-sm:order-last max-sm:col-span-2"
            ><span class="block h-full rounded bg-primary/70 transition-[width] duration-300" :style="{ width: width(e.count) }"></span
          ></span>
          <span class="text-right tabular-nums">{{ nf(e.count) }}</span>
        </div>
      </div>
    </div>
    <template #caption>Windows Server 2022, 102 recordings. Volume and bars are on a log scale.</template>
  </Explorable>
</template>
