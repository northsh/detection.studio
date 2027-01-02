<script setup lang="ts">
/** The same tests under each logging setup: events logged during a test, in the middle of the tests. */
import { computed, ref } from "vue";
import figures from "virtual:labs-figures";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";

const system = ref(figures.volumes[0].system);
const shown = computed(() => figures.volumes.find((v) => v.system === system.value)!);
const top = Math.max(...figures.volumes.flatMap((v) => v.setups.map((s) => s.median)));
const options = figures.volumes.map((v) => ({ value: v.system, label: v.name.replace("Windows Server", "Server") }));
</script>

<template>
  <Explorable title="Events logged in a typical test" test-id="labs-volumes">
    <template #controls><ExSegmented v-model="system" :options="options" /></template>
    <div class="flex flex-col gap-3 px-4 py-4">
      <div
        v-for="s in shown.setups"
        :key="s.id"
        class="grid grid-cols-[minmax(0,1fr)_2.5rem] items-center gap-x-3 gap-y-1 sm:grid-cols-[14rem_minmax(0,1fr)_2.5rem]"
      >
        <span class="text-sm">{{ s.name }}</span>
        <span class="h-5 overflow-hidden rounded bg-muted max-sm:order-last max-sm:col-span-2"
          ><span class="block h-full rounded bg-primary transition-[width] duration-300" :style="{ width: `${(s.median / top) * 100}%` }"></span
        ></span>
        <span class="text-right text-sm font-medium tabular-nums">{{ s.median }}</span>
      </div>
    </div>
    <template #caption>Median of {{ shown.tests }} tests that ran with all five setups on {{ shown.name }}.</template>
  </Explorable>
</template>
