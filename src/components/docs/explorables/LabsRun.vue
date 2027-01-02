<script setup lang="ts">
/** One run of a test in the cluster, step by step: what exists at each step, and the status Kubernetes shows. */
import { computed, ref } from "vue";
import { PhClipboardText, PhDatabase, PhDesktopTower, PhGear, PhPlayCircle } from "@phosphor-icons/vue";
import Explorable from "./Explorable.vue";
import { RUN_STEPS, type RunStep } from "@/lib/explorables/labs";

const index = ref(0);
const step = computed(() => RUN_STEPS[index.value]);
type Part = RunStep["focus"];
const PARTS: { id: Part; name: string; sub: string; icon: typeof PhGear }[] = [
  { id: "run", name: "Run", sub: "LabCollectionRun", icon: PhClipboardText },
  { id: "operator", name: "Operator", sub: "A small program", icon: PhGear },
  { id: "job", name: "Job", sub: "Runs once", icon: PhPlayCircle },
  { id: "logs", name: "Logs", sub: "Kept afterwards", icon: PhDatabase },
];
const look = (id: Part) =>
  step.value.focus === id ? "border-primary bg-primary/10" : step.value.alive.includes(id) ? "bg-background" : "border-dashed bg-transparent opacity-35";
</script>

<template>
  <Explorable title="One run, step by step" test-id="labs-run">
    <template #controls>
      <span class="text-xs text-muted-foreground tabular-nums">{{ index + 1 }} of {{ RUN_STEPS.length }}</span>
    </template>
    <div class="grid gap-4 p-4 sm:grid-cols-[minmax(0,1fr)_9.5rem]">
      <div class="rounded-xl bg-muted/60 p-3">
        <div class="mb-2 text-xs font-medium text-muted-foreground">Kubernetes cluster</div>
        <div class="grid grid-cols-2 gap-2">
          <div
            v-for="p in PARTS"
            :key="p.id"
            class="rounded-lg border px-3 py-2.5 transition-[opacity,background-color,border-color] duration-300"
            :class="look(p.id)"
          >
            <component :is="p.icon" weight="duotone" class="mb-1 size-5 text-primary" aria-hidden="true" />
            <div class="text-sm font-medium">{{ p.name }}</div>
            <div class="text-xs text-muted-foreground">{{ p.sub }}</div>
          </div>
        </div>
      </div>
      <div class="rounded-xl bg-muted/60 p-3">
        <div class="mb-2 text-xs font-medium text-muted-foreground">Throwaway</div>
        <div class="rounded-lg border px-3 py-2.5 transition-[opacity,background-color,border-color] duration-300" :class="look('machine')">
          <PhDesktopTower weight="duotone" class="mb-1 size-5 text-primary" aria-hidden="true" />
          <div class="text-sm font-medium">Machine</div>
          <div class="text-xs text-muted-foreground">New for each run</div>
        </div>
      </div>
    </div>
    <div class="grid gap-4 border-t p-4 sm:grid-cols-[minmax(0,1fr)_17rem]">
      <!-- Every step sits in the same grid cell, so the height stays that of the longest -->
      <div class="grid">
        <div v-for="(s, i) in RUN_STEPS" :key="s.title" class="col-start-1 row-start-1" :class="i === index ? '' : 'invisible'" :aria-hidden="i !== index">
          <div class="text-base font-semibold">{{ s.title }}</div>
          <p class="mt-1 text-sm leading-relaxed text-muted-foreground">{{ s.text }}</p>
        </div>
      </div>
      <pre class="min-h-24 overflow-x-auto rounded-lg bg-muted px-3 py-2.5 font-mono text-xs leading-relaxed"><span class="text-muted-foreground">status:</span>
<template v-for="line in step.status" :key="line">  {{ line }}
</template></pre>
    </div>
    <div class="flex items-center justify-between border-t px-4 py-3">
      <button type="button" class="rounded-md border px-3 py-1.5 text-sm font-medium disabled:opacity-40" :disabled="index === 0" @click="index--">Back</button>
      <div class="flex gap-1.5">
        <button
          v-for="(s, i) in RUN_STEPS"
          :key="s.title"
          type="button"
          class="h-2 rounded-full transition-all"
          :class="i === index ? 'w-6 bg-primary' : 'w-2 bg-foreground/20 hover:bg-foreground/40'"
          :aria-label="`Step ${i + 1}: ${s.title}`"
          :aria-current="i === index ? 'step' : undefined"
          @click="index = i"
        ></button>
      </div>
      <button
        type="button"
        class="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground disabled:opacity-40"
        :disabled="index === RUN_STEPS.length - 1"
        @click="index++"
      >
        Next
      </button>
    </div>
  </Explorable>
</template>
