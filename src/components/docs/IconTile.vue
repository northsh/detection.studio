<script setup lang="ts">
/** A small tinted square holding a docs icon (see src/docs/icons.ts). */
import { computed } from "vue";
import { docsIcon } from "@/docs/icons";

const props = withDefaults(defineProps<{ name?: string; size?: "sm" | "md" }>(), { size: "md" });
const entry = computed(() => docsIcon(props.name));
</script>

<template>
  <span
    v-if="entry"
    class="inline-flex shrink-0 items-center justify-center rounded-lg ring-1 ring-inset"
    :class="[entry.tint, size === 'sm' ? 'size-5 rounded-md' : 'size-8']"
  >
    <component :is="entry.icon" :class="size === 'sm' ? 'size-3' : 'size-4'" />
  </span>
</template>
