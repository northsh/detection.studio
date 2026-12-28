<script setup lang="ts">
/** A section of the Inspector that rolls up, and stays that way between visits */
import { ref, type Component } from "vue";
import { CollapsibleContent, CollapsibleRoot, CollapsibleTrigger } from "reka-ui";
import { ChevronRight } from "lucide-vue-next";

const props = defineProps<{
  id: string;
  title: string;
  icon: Component;
  /** The section in a few words, seen when it is rolled up too */ summary?: string;
  warn?: boolean;
}>();
const KEY = `rollout-${props.id}`;
const read = () => {
  try {
    return localStorage.getItem(KEY) !== "closed";
  } catch {
    return true;
  }
};
const open = ref(read());
function set(value: boolean) {
  open.value = value;
  try {
    if (value) localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, "closed");
  } catch {
    // Not remembered, that is all
  }
}
</script>

<template>
  <CollapsibleRoot :open="open" class="border-b" :data-test-id="`inspect-${id}`" @update:open="set">
    <CollapsibleTrigger class="flex h-7 w-full items-center gap-2 bg-(--pane-bar) px-2 text-left text-xs hover:bg-(--pane-bar-active)">
      <ChevronRight class="size-3 shrink-0 text-muted-foreground transition-transform duration-150" :class="open && 'rotate-90'" />
      <component :is="icon" weight="duotone" class="size-3.5 shrink-0 text-muted-foreground" />
      <span class="shrink-0 font-semibold">{{ title }}</span>
      <span class="ml-auto min-w-0 truncate tabular-nums" :class="warn ? 'font-medium text-amber-700 dark:text-amber-400' : 'text-muted-foreground'">{{
        summary
      }}</span>
    </CollapsibleTrigger>
    <CollapsibleContent class="rollout overflow-hidden text-xs">
      <div class="px-3 py-2"><slot /></div>
    </CollapsibleContent>
  </CollapsibleRoot>
</template>

<style scoped>
.rollout[data-state="open"] {
  animation: roll 170ms ease-out;
}
.rollout[data-state="closed"] {
  animation: roll 140ms ease-in reverse;
}
@keyframes roll {
  from {
    height: 0;
  }
  to {
    height: var(--reka-collapsible-content-height);
  }
}
@media (prefers-reduced-motion: reduce) {
  .rollout {
    animation: none !important;
  }
}
</style>
