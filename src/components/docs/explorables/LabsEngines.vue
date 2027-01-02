<script setup lang="ts">
/** Why converted rules went wrong on Elasticsearch, by query language. */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { ENGINES, ENGINE_CASES, type Engine } from "@/lib/explorables/labs";

const engine = ref<Engine>("lucene");
const shown = computed(() => ENGINES.find((e) => e.id === engine.value)!);
const top = Math.max(...ENGINES.flatMap((e) => e.causes.map((c) => c.cases)));
const options = ENGINES.map((e) => ({ value: e.id, label: e.name }));
const nf = (n: number) => n.toLocaleString("en-GB");
</script>

<template>
  <Explorable title="Checks that went wrong, by cause" test-id="labs-engines">
    <template #controls><ExSegmented v-model="engine" :options="options" /></template>
    <div class="px-4 py-4">
      <div class="mb-4 flex items-baseline gap-2">
        <span class="text-2xl font-semibold tracking-tight tabular-nums">{{ nf(ENGINE_CASES - shown.passed) }}</span>
        <span class="text-sm text-muted-foreground tabular-nums">of {{ nf(ENGINE_CASES) }} checks</span>
      </div>
      <div class="flex flex-col gap-2.5">
        <div
          v-for="c in shown.causes"
          :key="c.text"
          class="grid grid-cols-[minmax(0,1fr)_2.5rem] items-center gap-x-3 gap-y-1 text-sm sm:grid-cols-[19rem_minmax(0,1fr)_2.5rem]"
        >
          <span>{{ c.text }}</span>
          <span class="h-4 overflow-hidden rounded bg-muted max-sm:order-last max-sm:col-span-2"
            ><span
              class="block h-full min-w-0.5 rounded transition-[width] duration-300"
              :class="c.silent ? 'bg-rose-500' : 'bg-foreground/30'"
              :style="{ width: `${(c.cases / top) * 100}%` }"
            ></span
          ></span>
          <span class="text-right tabular-nums">{{ c.cases }}</span>
        </div>
      </div>
    </div>
    <template #caption>
      <span class="inline-flex flex-wrap gap-x-5 gap-y-1">
        <span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-sm bg-rose-500"></span>Wrong result, no error</span>
        <span class="inline-flex items-center gap-1.5"><span class="size-2.5 rounded-sm bg-foreground/30"></span>Error, or refused before it ran</span>
      </span>
    </template>
  </Explorable>
</template>
