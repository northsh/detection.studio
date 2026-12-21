<script setup lang="ts" generic="T extends string | number">
/** A small segmented control: one of a few options. */
const model = defineModel<T>({ required: true });
defineProps<{ options: { value: T; label: string }[]; label?: string; /** Options are code, such as field names or masks */ mono?: boolean }>();
</script>

<template>
  <div class="flex items-center gap-2 text-xs">
    <span v-if="label" class="text-muted-foreground">{{ label }}</span>
    <div class="flex flex-wrap items-center gap-0.5 rounded-lg bg-muted p-0.5 font-medium" role="radiogroup" :aria-label="label">
      <button
        v-for="o in options"
        :key="String(o.value)"
        type="button"
        role="radio"
        :aria-checked="model === o.value"
        class="rounded-md px-2 py-0.5 whitespace-nowrap transition-all duration-200"
        :class="[mono ? 'font-mono' : '', model === o.value ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground']"
        @click="model = o.value"
      >
        {{ o.label }}
      </button>
    </div>
  </div>
</template>
