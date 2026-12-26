<script setup lang="ts">
/** A rule's severity as one to five bars. Only high and critical take a colour */
import { computed } from "vue";
import { LEVELS } from "@/lib/ruleLevels";

const props = defineProps<{ level?: string }>();
const height = computed(() => LEVELS.indexOf((props.level ?? "").toLowerCase()) + 1);
const color = computed(() =>
  height.value === 5 ? "text-red-600 dark:text-red-500" : height.value === 4 ? "text-orange-600 dark:text-orange-400" : "text-muted-foreground",
);
</script>

<template>
  <svg viewBox="0 0 14 12" class="h-3 w-3.5 shrink-0" :class="color" role="img" :aria-label="level || 'no level'">
    <title>{{ level || "no level" }}</title>
    <rect v-for="i in 5" :key="i" :x="(i - 1) * 3" :y="10 - i * 2" width="2" :height="i * 2 + 2" fill="currentColor" :opacity="i <= height ? 1 : 0.22" />
  </svg>
</template>
