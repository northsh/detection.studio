<script setup lang="ts">
/** The platforms a page applies to (src/docs/pagePlatforms.ts), each logo linking to its guide */
import { computed } from "vue";
import IconTile from "./IconTile.vue";
import { applicabilityOf } from "@/lib/docsPlatforms";

const props = defineProps<{ path: string }>();
const applies = computed(() => applicabilityOf(props.path));
const names = computed(() => {
  const n = applies.value?.platforms.map((p) => p.name) ?? [];
  return n.length > 1 ? `${n.slice(0, -1).join(", ")} and ${n.at(-1)}` : (n[0] ?? "");
});
</script>

<template>
  <span v-if="applies?.every" class="text-xs text-muted-foreground" :title="applies.why" data-test-id="docs-platforms">Every SIEM</span>
  <span v-else-if="applies" class="inline-flex flex-wrap items-center gap-1" :title="applies.why" data-test-id="docs-platforms">
    <span class="sr-only">Applies to {{ names }}</span>
    <router-link v-for="p in applies.platforms" :key="p.id" :to="p.url" :title="p.name" :aria-label="`${p.name} guide`" class="rounded-md hover:opacity-80">
      <IconTile :name="p.icon" size="sm" />
    </router-link>
  </span>
</template>
