<script lang="ts" setup>
import type { ToasterProps } from "vue-sonner";
import { CircleCheckIcon, InfoIcon, Loader2Icon, OctagonXIcon, TriangleAlertIcon, XIcon } from "lucide-vue-next";
import { cn } from "@/lib/utils";
import { useAppColorMode } from "@/composables/useAppColorMode";
import { Toaster as Sonner } from "vue-sonner";
import "vue-sonner/style.css";

const props = defineProps<ToasterProps>();
const { isDark } = useAppColorMode();
</script>

<template>
  <Sonner
    :class="cn('toaster group', props.class)"
    :style="{
      '--normal-bg': 'var(--popover)',
      '--normal-text': 'var(--popover-foreground)',
      '--normal-border': 'var(--border)',
      '--border-radius': 'var(--radius)',
    }"
    v-bind="props"
    :theme="isDark ? 'dark' : 'light'"
  >
    <template #success-icon>
      <CircleCheckIcon class="size-4 text-emerald-700 dark:text-emerald-400" />
    </template>
    <template #info-icon>
      <InfoIcon class="size-4" />
    </template>
    <template #warning-icon>
      <TriangleAlertIcon class="size-4 text-amber-700 dark:text-amber-400" />
    </template>
    <template #error-icon>
      <OctagonXIcon class="size-4 text-red-700 dark:text-red-400" />
    </template>
    <template #loading-icon>
      <div>
        <Loader2Icon class="size-4 animate-spin" />
      </div>
    </template>
    <template #close-icon>
      <XIcon class="size-4" />
    </template>
  </Sonner>
</template>

<style>
/* The library sets its own greys and blacks for these parts */
[data-sonner-toaster] [data-sonner-toast][data-styled="true"] {
  [data-description] {
    color: color-mix(in oklab, var(--popover-foreground) 78%, var(--popover));
  }
  [data-button][data-cancel] {
    color: var(--secondary-foreground);
    background: var(--secondary);
  }
  &:focus-visible,
  [data-button]:focus-visible {
    box-shadow: 0 0 0 2px var(--ring);
  }
}
</style>
