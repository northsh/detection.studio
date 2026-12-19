<script setup lang="ts">
/** "Updated 12 December 2026" under a docs page, from the page's latest commit (virtual:docs-git). */
import { computed } from "vue";
import dates from "virtual:docs-git";
import { isoDay, longDate } from "@/lib/docsDates";

const props = defineProps<{
  /** The page's docs path ("deeper/dcsync", "" for /docs) */
  path: string;
}>();

const updated = computed(() => dates[props.path]?.updated);
</script>

<template>
  <p v-if="updated" class="mt-12 text-xs text-muted-foreground" data-test-id="docs-updated">
    Updated <time :datetime="isoDay(updated)">{{ longDate(updated) }}</time>
  </p>
</template>
