<script setup lang="ts">
/** "On this page": the page's h2 and h3, highlighting the one being read. */
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute } from "vue-router";

const props = defineProps<{
  container: HTMLElement | null;
  /** Inline: a plain list at the top of the page, for screens without the side column */
  inline?: boolean;
}>();
const headings = ref<{ id: string; text: string; level: number }[]>([]);
const current = ref("");
let observer: IntersectionObserver | null = null;

async function collect() {
  observer?.disconnect();
  await nextTick();
  const els = [...(props.container?.querySelectorAll<HTMLElement>(".docs-prose h2[id], .docs-prose h3[id]") ?? [])];
  headings.value = els.map((el) => ({ id: el.id, text: el.textContent?.trim() ?? "", level: el.tagName === "H2" ? 2 : 3 }));
  current.value = headings.value[0]?.id ?? "";
  observer = new IntersectionObserver(
    (entries) => {
      const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (visible[0]) current.value = visible[0].target.id;
    },
    { rootMargin: "-64px 0px -70% 0px" },
  );
  els.forEach((el) => observer!.observe(el));
}

const route = useRoute();
// Client only: headings exist once the page has rendered in the browser
onMounted(() => watch(() => [route.path, props.container], () => setTimeout(collect, 50), { immediate: true }));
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
          :class="[h.level === 3 ? 'pl-6' : 'pl-3', current === h.id ? 'border-primary text-foreground font-medium' : 'border-transparent text-muted-foreground hover:text-foreground']"
          >{{ h.text }}</a
        >
      </li>
    </ul>
  </nav>
</template>
