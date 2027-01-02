<script setup lang="ts">
/** Which logs to switch on first: each log adds the tests that no log above it matched. */
import { computed, ref, watch } from "vue";
import figures from "virtual:labs-figures";
import { Check } from "lucide-vue-next";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { LOG_NAMES, covered, logSteps } from "@/lib/explorables/labs";

const props = defineProps<{ platform?: "windows" | "linux" | "macos" }>();
const platform = ref(props.platform ?? "windows");
const order = computed(() => figures.order[platform.value]);
const everything = computed(() => (1 << order.value.logs.length) - 1);
const on = ref(everything.value);
watch(platform, () => (on.value = everything.value));

const all = computed(() => covered(order.value.sets, everything.value));
const now = computed(() => covered(order.value.sets, on.value));
const steps = computed(() => logSteps(order.value.logs, order.value.sets, on.value));
const nf = (n: number) => n.toLocaleString("en-GB");
const share = (n: number) => `${(n / all.value) * 100}%`;
const PLATFORMS = [
  { value: "windows" as const, label: "Windows" },
  { value: "linux" as const, label: "Linux" },
  { value: "macos" as const, label: "macOS" },
];
</script>

<template>
  <Explorable title="Tests matched, log by log" test-id="labs-log-order">
    <template #controls><ExSegmented v-model="platform" :options="PLATFORMS" /></template>
    <div class="px-4 py-4">
      <div class="mb-3 flex items-baseline gap-2" aria-live="polite">
        <span class="text-2xl font-semibold tracking-tight tabular-nums">{{ nf(now) }}</span>
        <span class="text-sm text-muted-foreground tabular-nums">of {{ nf(all) }} tests</span>
      </div>
      <div class="flex flex-col gap-1">
        <button
          v-for="(step, i) in steps"
          :key="step.log"
          type="button"
          role="switch"
          :aria-checked="step.on"
          class="grid grid-cols-[1rem_minmax(0,1fr)_3.5rem] items-center gap-x-3 gap-y-1.5 rounded-lg px-2 py-2 text-left hover:bg-muted/60 sm:grid-cols-[1rem_12rem_minmax(0,1fr)_3.5rem]"
          @click="on ^= 1 << i"
        >
          <span class="grid size-4 place-items-center rounded border" :class="step.on ? 'border-primary bg-primary text-primary-foreground' : 'bg-background'"
            ><Check v-if="step.on" class="size-3" stroke-width="3"
          /></span>
          <span class="min-w-0">
            <span class="block text-sm font-medium">{{ LOG_NAMES[step.log]?.name ?? step.log }}</span>
            <span class="block truncate text-xs text-muted-foreground">{{ LOG_NAMES[step.log]?.setting }}</span>
          </span>
          <span class="relative h-5 overflow-hidden rounded bg-muted max-sm:order-last max-sm:col-span-2 max-sm:col-start-2">
            <span class="absolute inset-y-0 left-0 bg-primary/20 transition-[width] duration-300" :style="{ width: share(step.before) }"></span>
            <span
              class="absolute inset-y-0 min-w-0.5 transition-[left,width,opacity] duration-300"
              :class="step.on ? 'bg-primary' : 'bg-foreground/25'"
              :style="{ left: share(step.before), width: share(step.adds) }"
            ></span>
          </span>
          <span class="text-right text-sm tabular-nums" :class="step.on ? 'font-medium' : 'text-muted-foreground'">+{{ nf(step.adds) }}</span>
        </button>
      </div>
    </div>
  </Explorable>
</template>
