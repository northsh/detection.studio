<script setup lang="ts">
/** A small tinted square holding a docs icon (see src/docs/icons.ts). */
import { computed } from "vue";
import { docsIcon } from "@/docs/icons";

const props = withDefaults(defineProps<{ name?: string; size?: "sm" | "md"; /** A CSS colour that replaces the icon's own tint */ accent?: string }>(), {
  size: "md",
  accent: undefined,
});
const entry = computed(() => docsIcon(props.name));
const accentStyle = computed(() =>
  props.accent
    ? {
        color: props.accent,
        backgroundColor: `color-mix(in oklab, ${props.accent} 14%, transparent)`,
        "--tw-ring-color": `color-mix(in oklab, ${props.accent} 35%, transparent)`,
      }
    : undefined,
);
</script>

<template>
  <span
    v-if="entry"
    class="inline-flex shrink-0 items-center justify-center rounded-lg ring-1 ring-inset"
    :class="[accent ? '' : entry.tint, size === 'sm' ? 'size-5 rounded-md' : 'size-8']"
    :style="accentStyle"
  >
    <component :is="entry.icon" v-bind="entry.logo ? {} : { weight: 'duotone' }" :class="size === 'sm' ? 'size-3.5' : 'size-[18px]'" />
  </span>
</template>
