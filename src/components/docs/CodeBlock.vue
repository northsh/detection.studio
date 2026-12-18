<script setup lang="ts">
/** A Shiki-highlighted code block from the docs markdown, with a copy button. */
import { ref, useTemplateRef } from "vue";
import { Check, Copy } from "lucide-vue-next";

defineProps<{ lang?: string; title?: string }>();
const body = useTemplateRef<HTMLElement>("body");
const copied = ref(false);
async function copy() {
  await navigator.clipboard.writeText(body.value?.querySelector("pre")?.textContent ?? "");
  copied.value = true;
  setTimeout(() => (copied.value = false), 1500);
}
</script>

<template>
  <div class="code-block not-prose group relative my-5 rounded-xl border bg-card overflow-hidden" :data-code-title="title || lang">
    <div v-if="title" class="flex items-center border-b px-3 py-1.5 text-xs text-muted-foreground">
      <span class="font-medium text-foreground/80">{{ title }}</span>
    </div>
    <button
      type="button"
      class="absolute right-2 top-2 z-10 rounded-md border bg-background/80 p-1 text-muted-foreground opacity-0 backdrop-blur transition-opacity hover:text-foreground group-hover:opacity-100 focus:opacity-100"
      :class="{ 'top-10': title }"
      aria-label="Copy code"
      @click="copy"
    >
      <Check v-if="copied" class="size-3.5" />
      <Copy v-else class="size-3.5" />
    </button>
    <span v-if="lang && !title" class="pointer-events-none absolute right-3 top-2 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground/70 group-hover:opacity-0">{{ lang }}</span>
    <div ref="body" class="overflow-x-auto"><slot /></div>
  </div>
</template>
