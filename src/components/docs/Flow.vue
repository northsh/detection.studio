<script setup lang="ts">
/**
 * A small left-to-right flow of steps, stacked vertically on narrow screens.
 * In markdown: <Flow :steps="[{ label: 'rules/', sub: 'Sigma YAML' }, { label: 'sigma convert', code: true }]" />
 * An edge label (`via`) sits on the arrow into its step.
 */
export interface FlowStep {
  label: string;
  /** A second, muted line */
  sub?: string;
  /** Render the label as code */
  code?: boolean;
  /** Text on the arrow leading into this step */
  via?: string;
  /** Highlight the step */
  accent?: boolean;
}

defineProps<{ steps: FlowStep[]; caption?: string }>();
</script>

<template>
  <figure class="not-prose my-6" data-test-id="docs-flow">
    <div class="flex flex-col items-stretch sm:flex-row sm:items-center" role="list">
      <template v-for="(step, i) in steps" :key="i">
        <div v-if="i > 0" aria-hidden="true" class="flex shrink-0 items-center justify-center gap-1.5 py-1 text-muted-foreground sm:w-16 sm:flex-col sm:gap-1 sm:px-1 sm:py-0">
          <span v-if="step.via" class="text-center text-[11px] leading-tight">{{ step.via }}</span>
          <svg class="size-4 rotate-90 sm:rotate-0" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
            <path d="M2 8h11M9 4l4 4-4 4" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
        <div
          role="listitem"
          class="min-w-0 flex-1 rounded-lg border px-3 py-2 text-center"
          :class="step.accent ? 'border-primary/40 bg-primary/5' : 'bg-card'"
        >
          <div class="text-sm font-medium break-words" :class="step.code ? 'font-mono text-xs' : ''">{{ step.label }}</div>
          <div v-if="step.sub" class="mt-0.5 text-xs text-muted-foreground">{{ step.sub }}</div>
        </div>
      </template>
    </div>
    <figcaption v-if="caption" class="mt-2 text-center text-xs text-muted-foreground">{{ caption }}</figcaption>
  </figure>
</template>
