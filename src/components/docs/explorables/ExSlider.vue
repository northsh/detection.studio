<script setup lang="ts">
/** A labelled range input with its value shown beside it. */
const model = defineModel<number>({ required: true });
defineProps<{ label: string; min: number; max: number; step?: number; format?: (v: number) => string }>();
</script>

<template>
  <label class="flex items-center gap-2 text-xs">
    <span class="text-muted-foreground">{{ label }}</span>
    <input v-model.number="model" type="range" class="ex-range w-24 sm:w-32" :min="min" :max="max" :step="step ?? 1" :aria-label="label" />
    <span class="min-w-[3.5ch] font-mono tabular-nums text-foreground">{{ format ? format(model) : model }}</span>
  </label>
</template>
