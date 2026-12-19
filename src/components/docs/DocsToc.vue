<script setup lang="ts">
/**
 * "On this page": the page's h2 and h3, read from its markdown at build time
 * (see pageToc in src/docs/markdown.ts), so the list is in the prerendered
 * HTML. In the browser it also highlights the heading being read.
 */
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { pageFor } from "@/docs/nav";

const props = defineProps<{
  container: HTMLElement | null;
  /** Inline: a plain list at the top of the page, for screens without the side column */
  inline?: boolean;
}>();
const route = useRoute();
const headings = computed(() => pageFor(route.path)?.frontmatter.toc ?? []);
const current = ref(headings.value[0]?.id ?? "");
let observer: IntersectionObserver | null = null;

async function watchHeadings() {
  observer?.disconnect();
  await nextTick();
  current.value = headings.value[0]?.id ?? "";
  const els = headings.value.map((h) => props.container?.querySelector<HTMLElement>(`[id="${h.id}"]`)).filter((el): el is HTMLElement => !!el);
  observer = new IntersectionObserver(
    (entries) => {
      const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (visible[0]) current.value = visible[0].target.id;
    },
    { rootMargin: "-64px 0px -70% 0px" },
  );
  els.forEach((el) => observer!.observe(el));
}

// The highlight needs the page's headings in the DOM, so it starts in the browser
onMounted(() =>
  watch(
    () => [route.path, props.container],
    () => setTimeout(watchHeadings, 50),
    { immediate: true },
  ),
);
onBeforeUnmount(() => observer?.disconnect());
</script>

<template>
  <nav v-if="headings.length && inline" class="mb-10 border-b pb-6 text-sm" aria-label="On this page" data-test-id="docs-toc-inline">
    <ul class="space-y-1.5">
      <li v-for="h in headings" :key="h.id" :class="h.level === 3 && 'pl-4'">
        <a :href="`#${h.id}`" class="docs-toc-link text-primary hover:underline" :class="h.level === 3 && 'text-[13px]'">{{ h.text }}</a>
      </li>
    </ul>
  </nav>
  <nav v-else-if="headings.length" class="text-sm" aria-label="On this page">
    <div class="mb-3 text-xs font-semibold text-foreground">On this page</div>
    <ul class="space-y-2 border-l">
      <li v-for="h in headings" :key="h.id">
        <a
          :href="`#${h.id}`"
          class="-ml-px block border-l transition-colors"
          :class="[
            h.level === 3 ? 'pl-6' : 'pl-3',
            current === h.id ? 'border-primary text-foreground font-medium' : 'border-transparent text-muted-foreground hover:text-foreground',
          ]"
          >{{ h.text }}</a
        >
      </li>
    </ul>
  </nav>
</template>
