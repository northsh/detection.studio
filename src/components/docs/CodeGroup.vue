<script setup lang="ts">
/**
 * Tabs over consecutive titled code blocks (```spl [Splunk]). The blocks are
 * rendered by the markdown; this shows one at a time by their titles.
 */
import { onMounted, ref, useTemplateRef } from "vue";

const root = useTemplateRef<HTMLElement>("root");
const titles = ref<string[]>([]);
const active = ref(0);
const ready = ref(false);

function show(i: number) {
  active.value = i;
  root.value?.querySelectorAll<HTMLElement>(":scope > .panels > .code-block").forEach((el, j) => {
    el.hidden = j !== i;
  });
}

onMounted(() => {
  const blocks = root.value?.querySelectorAll<HTMLElement>(":scope > .panels > .code-block") ?? [];
  titles.value = [...blocks].map((b) => b.dataset.codeTitle ?? "");
  show(0);
  ready.value = true;
});
</script>

<template>
  <div ref="root" class="code-group not-prose my-5 rounded-xl border bg-card overflow-hidden">
    <div class="flex gap-1 border-b px-2 pt-1.5" role="tablist">
      <button
        v-for="(t, i) in titles"
        :key="t"
        type="button"
        role="tab"
        :aria-selected="i === active"
        class="-mb-px border-b-2 px-2.5 pb-1.5 pt-0.5 text-xs font-medium transition-colors"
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
/* Before hydration only the first block shows */
.panels > :deep(.code-block) { margin: 0; border: 0; border-radius: 0; }
.panels:not(.ready) > :deep(.code-block:not(:first-child)) { display: none; }
.panels > :deep(.code-block > div:first-child:not(.overflow-x-auto)) { display: none; }
</style>
