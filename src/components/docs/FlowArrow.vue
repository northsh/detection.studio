<script setup lang="ts">
/** The arrow between two boxes of a <Flow>, with an optional label. */
defineProps<{ via?: string }>();
</script>

<template>
  <div aria-hidden="true" class="flex shrink-0 items-center justify-center gap-1.5 py-1 text-muted-foreground sm:w-14 sm:flex-col sm:gap-1 sm:px-1 sm:py-0">
    <span v-if="via" class="text-center text-xs leading-tight">{{ via }}</span>
    <svg class="size-4 rotate-90 sm:rotate-0" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
      <path d="M2 8h11M9 4l4 4-4 4" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  </div>
</template>
