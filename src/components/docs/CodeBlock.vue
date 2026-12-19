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
    <!-- The title or language sits in a header bar, so it never covers the first line of code -->
    <div v-if="title || lang" class="flex h-8 items-center border-b px-3 text-xs text-muted-foreground">
      <span v-if="title" class="font-medium text-foreground/80">{{ title }}</span>
      <span v-else class="font-medium">{{ lang }}</span>
    </div>
    <button
      type="button"
      class="absolute right-2 z-10 rounded-md border bg-background/80 p-1 text-muted-foreground opacity-0 backdrop-blur transition-opacity hover:text-foreground group-hover:opacity-100 focus:opacity-100"
      :class="title || lang ? 'top-1' : 'top-2'"
      aria-label="Copy code"
      @click="copy"
    >
      <Check v-if="copied" class="size-3.5" />
      <Copy v-else class="size-3.5" />
    </button>
    <div ref="body" class="overflow-x-auto"><slot /></div>
  </div>
</template>
