<script setup lang="ts">
/** One release's notes: a screenshot over each section, long lists folded */
import { computed } from "vue";
import { ChevronDown } from "lucide-vue-next";
import { releaseSections } from "@/composables/useChangelog";

const props = defineProps<{
  markdown: string;
  /** On a handbook page: videos start when asked, and folds take the page's own arrow */ still?: boolean;
  heading?: "h3" | "h4";
}>();
const LONG = 5;
const sections = computed(() =>
  releaseSections(props.markdown).map((s) => ({
    ...s,
    html: props.still
      ? s.html.replace(/<video\b([^>]*)>/gi, (_tag, attrs: string) => `<video${attrs.replace(/\s+autoplay\b/i, "")} controls preload="none">`)
      : s.html,
  })),
);
</script>

<template>
  <div class="release-notes not-prose">
    <section v-for="(s, i) in sections" :key="i">
      <component :is="heading ?? 'h3'" v-if="s.title" v-html="s.title" />
      <div v-if="s.html" v-html="s.html" />
      <details v-if="s.items > LONG" class="group">
        <summary><ChevronDown v-if="!still" class="size-4 transition-transform group-open:rotate-180" aria-hidden="true" />Show all {{ s.items }}</summary>
        <div v-html="s.list" />
      </details>
      <div v-else-if="s.list" v-html="s.list" />
    </section>
  </div>
</template>

<style scoped>
@reference '@/assets/index.css';

.release-notes {
  @apply space-y-10 text-[15px] leading-relaxed break-words text-muted-foreground sm:text-sm sm:leading-relaxed;
}
section {
  @apply flex flex-col gap-3;
}
section > :is(h3, h4) {
  @apply text-lg leading-snug font-semibold text-balance text-foreground;
}
summary {
  @apply inline-flex min-h-9 cursor-pointer list-none items-center gap-1.5 font-medium text-foreground select-none pointer-coarse:min-h-11;
}
summary::-webkit-details-marker {
  display: none;
}
.release-notes :deep(p:empty) {
  display: none;
}
.release-notes :deep(p + p) {
  @apply mt-3;
}
.release-notes :deep(ul) {
  @apply list-disc space-y-1.5 pl-5;
}
.release-notes :deep(strong) {
  @apply font-semibold text-foreground;
}
.release-notes :deep(a) {
  @apply text-primary underline-offset-2 hover:underline;
}
.release-notes :deep(code) {
  @apply rounded bg-muted px-1 py-0.5 font-mono text-[0.85em] text-foreground;
}
.release-notes :deep(:is(video, img)) {
  @apply h-auto w-full rounded-lg;
}
.release-notes :deep(.release-shot) {
  @apply my-1 overflow-hidden rounded-xl border bg-muted p-1.5 shadow-sm sm:p-2;
}
</style>
