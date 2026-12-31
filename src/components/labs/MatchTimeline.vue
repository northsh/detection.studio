<script setup lang="ts">
/** When one rule matched in the log recording, on an axis shared by the rules of the list */
defineProps<{ offsets: number[]; span: number }>();
</script>

<template>
  <span class="relative block h-3">
    <span v-if="offsets.length" class="absolute inset-x-0 top-1/2 h-px bg-border" />
    <span
      v-for="(offset, i) in offsets"
      :key="i"
      class="absolute inset-y-0 w-[3px] -translate-x-1/2 rounded-[1px] bg-primary"
      :style="{ left: `${(offset / span) * 100}%` }"
    />
    <span v-if="offsets.length" class="sr-only">First match after {{ offsets[0].toFixed(1) }} s</span>
  </span>
</template>
