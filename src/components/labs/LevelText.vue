<script setup lang="ts">
/** A Sigma level as a word. Only high and critical get a colour. */
import type { Level } from "@/lib/labs";
import { sentenceCase } from "@/lib/labs";

defineProps<{ level: Level }>();
const TONE: Partial<Record<Level, string>> = {
  high: "text-orange-700 dark:text-orange-400",
  critical: "text-red-700 dark:text-red-400 font-medium",
};
</script>

<template>
  <span :class="TONE[level] ?? 'text-muted-foreground'">{{ sentenceCase(level) }}</span>
</template>
