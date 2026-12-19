<script setup lang="ts">
/**
 * A screenshot or illustration in a docs page.
 *
 *   <Screenshot src="/images/docs/clickfix/lure.png" alt="..." caption="..." />
 *
 * `src` is a path under public/, written from the site root; the base path is
 * added here. Images rendered from the HTML mock-ups in docs-assets/screens are
 * illustrations, so their caption starts with "Illustration" unless `capture`
 * is set for a real screen capture.
 */
import { computed } from "vue";

const props = defineProps<{ src: string; alt: string; caption?: string; capture?: boolean; width?: number }>();
const url = computed(() => (props.src.startsWith("/") ? import.meta.env.BASE_URL.replace(/\/$/, "") + props.src : props.src));
</script>

<template>
  <figure class="not-prose my-6">
    <a :href="url" target="_blank" rel="noopener" class="block overflow-hidden rounded-xl border bg-muted/30">
      <img :src="url" :alt="alt" :width="width" loading="lazy" decoding="async" class="mx-auto block h-auto max-w-full" />
    </a>
    <figcaption v-if="caption || !capture" class="mt-2 text-xs leading-snug text-muted-foreground">
      <span v-if="!capture" class="font-medium">Illustration. </span>{{ caption }}
    </figcaption>
  </figure>
</template>
