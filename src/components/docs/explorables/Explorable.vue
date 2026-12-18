<script setup lang="ts">
/**
 * The frame every interactive explainer shares: a title, controls on the
 * right, the drawing, and a caption that reacts to the controls.
 */
defineProps<{ title: string; testId?: string }>();
</script>

<template>
  <figure class="explorable not-prose my-8 overflow-hidden rounded-2xl border bg-card shadow-xs" :data-test-id="testId">
    <header class="flex flex-wrap items-center gap-x-4 gap-y-2 border-b bg-muted/30 px-4 py-2.5">
      <span class="text-sm font-semibold tracking-tight">{{ title }}</span>
      <div class="ml-auto flex flex-wrap items-center gap-x-4 gap-y-2"><slot name="controls" /></div>
    </header>
    <div class="relative"><slot /></div>
    <figcaption v-if="$slots.caption" class="border-t px-4 py-3 text-[13px] leading-relaxed text-muted-foreground">
      <slot name="caption" />
    </figcaption>
  </figure>
</template>
