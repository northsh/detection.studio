<script setup lang="ts">
/**
 * Tabs over consecutive titled code blocks (```spl [Splunk]). The blocks are
 * rendered by the markdown; this shows one at a time by their titles.
 */
import { onBeforeUnmount, onMounted, ref, useTemplateRef, watch } from "vue";
import { preferredTab } from "@/lib/docsLanguage";
import { useDocsLanguage } from "@/composables/useDocsLanguage";

const root = useTemplateRef<HTMLElement>("root");
const tabs = useTemplateRef<HTMLElement>("tabs");
const titles = ref<string[]>([]);
const active = ref(0);
const ready = ref(false);

const language = useDocsLanguage();
watch(language, () => show(preferredTab(titles.value, language.value)));

/** Tabs stay on one line and scroll; fade whichever edge has more tabs behind it */
const fadeStart = ref(false);
const fadeEnd = ref(false);
function edges() {
  const el = tabs.value;
  if (!el) return;
  fadeStart.value = el.scrollLeft > 1;
  fadeEnd.value = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
}
let observer: ResizeObserver | undefined;

function show(i: number) {
  active.value = i;
  const bar = tabs.value;
  const tab = bar?.children[i] as HTMLElement | undefined;
  if (bar && tab) {
    // Bring a half-hidden tab clear of the 2.5rem fade, without scrolling the page
    const t = tab.getBoundingClientRect();
    const b = bar.getBoundingClientRect();
    if (t.left < b.left + 40) bar.scrollLeft -= b.left + 40 - t.left;
    else if (t.right > b.right - 40) bar.scrollLeft += t.right - (b.right - 40);
  }
  root.value?.querySelectorAll<HTMLElement>(":scope > .panels > .code-block").forEach((el, j) => {
    el.hidden = j !== i;
  });
}

onMounted(() => {
  const blocks = root.value?.querySelectorAll<HTMLElement>(":scope > .panels > .code-block") ?? [];
  titles.value = [...blocks].map((b) => b.dataset.codeTitle ?? "");
  show(preferredTab(titles.value, language.value));
  ready.value = true;
  if (tabs.value) {
    observer = new ResizeObserver(edges);
    observer.observe(tabs.value);
  }
});
onBeforeUnmount(() => observer?.disconnect());
</script>

<template>
  <div ref="root" class="code-group not-prose my-5 rounded-xl border bg-card overflow-hidden">
    <div
      ref="tabs"
      class="tabs flex gap-1 overflow-x-auto px-2 pt-1.5"
      :class="{ 'fade-start': fadeStart, 'fade-end': fadeEnd }"
      role="tablist"
      @scroll.passive="edges"
    >
      <button
        v-for="(t, i) in titles"
        :key="t"
        type="button"
        role="tab"
        :aria-selected="i === active"
        class="shrink-0 whitespace-nowrap border-b-2 px-2.5 pb-1.5 pt-0.5 text-xs font-medium transition-colors"
        :class="i === active ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground'"
        @click="show(i)"
      >
        {{ t }}
      </button>
    </div>
    <div class="panels" :class="{ ready }"><slot /></div>
  </div>
</template>

<style scoped>
/* The bottom rule is an inset shadow, so the active tab's border covers it inside the scroller */
.tabs {
  scrollbar-width: none;
  box-shadow: inset 0 -1px 0 var(--border);
}
.tabs::-webkit-scrollbar {
  display: none;
}
.tabs.fade-end {
  mask-image: linear-gradient(to right, #000 calc(100% - 2.5rem), transparent);
}
.tabs.fade-start {
  mask-image: linear-gradient(to left, #000 calc(100% - 2.5rem), transparent);
}
.tabs.fade-start.fade-end {
  mask-image: linear-gradient(to right, transparent, #000 2.5rem, #000 calc(100% - 2.5rem), transparent);
}
/* Before hydration only the first block shows */
.panels > :deep(.code-block) {
  margin: 0;
  border: 0;
  border-radius: 0;
}
.panels:not(.ready) > :deep(.code-block:not(:first-child)) {
  display: none;
}
.panels > :deep(.code-block > div:first-child:not(.overflow-x-auto)) {
  display: none;
}
</style>
