<script setup lang="ts">
/** The logos of the platforms a page's live examples convert to, each linking to its guide */
import { computed } from "vue";
import IconTile from "./IconTile.vue";
import { platformsFor } from "@/lib/docsPlatforms";

const props = defineProps<{ targets?: string[] }>();
const platforms = computed(() => platformsFor(props.targets));
const names = computed(() => {
  const n = platforms.value.map((p) => p.name);
  return n.length > 1 ? `${n.slice(0, -1).join(", ")} and ${n.at(-1)}` : (n[0] ?? "");
});
</script>

<template>
  <span v-if="platforms.length" class="inline-flex items-center gap-1" data-test-id="docs-platforms">
    <span class="sr-only">Examples convert to {{ names }}</span>
    <router-link v-for="p in platforms" :key="p.id" :to="p.url" :title="p.name" :aria-label="`${p.name} guide`" class="rounded-md hover:opacity-80">
      <IconTile :name="p.icon" size="sm" />
    </router-link>
  </span>
</template>
