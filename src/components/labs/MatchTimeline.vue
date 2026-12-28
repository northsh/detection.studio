<script setup lang="ts">
/** When each rule matched in the log recording: one row per rule, one mark per event. */
import { computed } from "vue";
import { matchTimeline, type LabsRule, type RuleHit } from "@/lib/labs";

const props = defineProps<{ hits: RuleHit[]; rules: Record<string, LabsRule>; selected?: string }>();
const emit = defineEmits<{ select: [rule: string] }>();

const marks = computed(() => matchTimeline(props.hits));
// A single instant still needs an axis
const span = computed(() => Math.max(1, marks.value.at(-1)?.offset ?? 0));
const rows = computed(() => {
  const seen = new Map<string, number[]>();
  for (const m of marks.value) seen.set(m.rule, [...(seen.get(m.rule) ?? []), m.offset]);
  return [...seen].map(([rule, offsets]) => ({ rule, offsets }));
});
const label = (s: number) => (s < 10 ? `${s.toFixed(1)} s` : `${Math.round(s)} s`);
</script>

<template>
  <section v-if="rows.length" class="rounded-lg border bg-card p-4" aria-label="Rule matches over time">
    <div class="flex flex-wrap items-baseline justify-between gap-x-4">
      <h2 class="text-sm font-semibold">Rule matches over time</h2>
      <p class="text-xs text-muted-foreground"><slot /></p>
    </div>
    <ul class="mt-3 max-h-64 space-y-0.5 overflow-y-auto">
      <li v-for="row in rows" :key="row.rule">
        <button
          type="button"
          class="grid w-full grid-cols-[minmax(0,2fr)_minmax(0,3fr)] items-center gap-3 rounded px-1.5 py-1 text-left text-xs hover:bg-accent"
          :class="selected === row.rule ? 'bg-accent text-foreground' : 'text-muted-foreground'"
          :aria-label="`${rules[row.rule].title}, first match after ${label(row.offsets[0])}`"
          @click="emit('select', row.rule)"
        >
          <span class="truncate" :title="rules[row.rule].title">{{ rules[row.rule].title }}</span>
          <span class="relative mx-1 h-4">
            <span class="absolute inset-x-0 top-1/2 h-px bg-border" />
            <span
              v-for="(offset, i) in row.offsets"
              :key="i"
              class="absolute top-0.5 h-3 w-1 -translate-x-1/2 rounded-full bg-primary"
              :style="{ left: `${(offset / span) * 100}%` }"
            />
          </span>
        </button>
      </li>
    </ul>
    <div class="mt-1 grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3 px-1.5 text-xs tabular-nums text-muted-foreground">
      <span />
      <span class="mx-1 flex justify-between"
        ><span>0 s</span><span>{{ label(span) }}</span></span
      >
    </div>
  </section>
</template>
