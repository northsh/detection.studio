<script setup lang="ts">
/**
 * A small left-to-right flow of steps, stacked vertically on narrow screens.
 * In markdown: <Flow :steps="[{ label: 'rules/', sub: 'Sigma YAML' }, { label: 'sigma convert', code: true }]" />
 * An edge label (`via`) sits on the arrow into its step.
 * For log paths, `title` and `mode` add a header with a push or pull badge, and
 * each step can list the ETL stages it performs in `etl`.
 */
import { computed } from "vue";

export type EtlStage = "extract" | "transform" | "load" | "buffer";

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
  /** ETL stages this step performs */
  etl?: EtlStage[];
}

const props = defineProps<{ steps: FlowStep[]; caption?: string; title?: string; mode?: "push" | "pull" | "both" }>();

const STAGES: { id: EtlStage; label: string; cls: string }[] = [
  { id: "extract", label: "Extract", cls: "bg-sky-500/15 text-sky-700 dark:text-sky-300" },
  { id: "transform", label: "Transform", cls: "bg-amber-500/15 text-amber-700 dark:text-amber-300" },
  { id: "load", label: "Load", cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" },
  { id: "buffer", label: "Buffer", cls: "bg-violet-500/15 text-violet-700 dark:text-violet-300" },
];
const stagesOf = (step: FlowStep) => STAGES.filter((s) => step.etl?.includes(s.id));
const hasEtl = computed(() => props.steps.some((s) => s.etl?.length));
const MODE = {
  push: { label: "Push", cls: "bg-primary/10 text-primary" },
  pull: { label: "Pull", cls: "bg-orange-500/15 text-orange-700 dark:text-orange-300" },
  both: { label: "Push and pull", cls: "bg-muted text-foreground" },
};
</script>

<template>
  <figure class="not-prose my-6" :class="title ? 'rounded-xl border bg-card/40 p-3' : ''" data-test-id="docs-flow">
    <div v-if="title || mode" class="mb-3 flex flex-wrap items-center gap-2">
      <span v-if="title" class="text-sm font-medium">{{ title }}</span>
      <span v-if="mode" class="ml-auto rounded-full px-2 py-0.5 text-[11px] font-medium" :class="MODE[mode].cls" data-test-id="flow-mode">
        {{ MODE[mode].label }}
      </span>
    </div>
    <div class="flex flex-col items-stretch sm:flex-row sm:items-center" role="list">
      <template v-for="(step, i) in steps" :key="i">
        <div v-if="i > 0" aria-hidden="true" class="flex shrink-0 items-center justify-center gap-1.5 py-1 text-muted-foreground sm:w-14 sm:flex-col sm:gap-1 sm:px-1 sm:py-0">
          <span v-if="step.via" class="text-center text-[10px] leading-tight sm:text-[11px]">{{ step.via }}</span>
          <svg class="size-4 rotate-90 sm:rotate-0" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
            <path d="M2 8h11M9 4l4 4-4 4" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
        <div
          role="listitem"
          class="min-w-0 flex-auto self-stretch rounded-lg border px-2 py-2 text-center sm:basis-0"
          :class="step.accent ? 'border-primary/40 bg-primary/5' : 'bg-card'"
        >
          <div class="text-sm font-medium" :class="step.code ? 'font-mono text-xs [overflow-wrap:anywhere]' : ''">{{ step.label }}</div>
          <div v-if="step.sub" class="mt-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere]">{{ step.sub }}</div>
          <div v-if="step.etl?.length" class="mt-1.5 flex flex-wrap justify-center gap-1">
            <span v-for="s in stagesOf(step)" :key="s.id" class="rounded px-1.5 py-px text-[10px] font-medium" :class="s.cls">{{ s.label }}</span>
          </div>
        </div>
      </template>
    </div>
    <figcaption v-if="caption" class="mt-2 text-center text-xs text-muted-foreground">{{ caption }}</figcaption>
    <span v-if="hasEtl" class="sr-only">Stages: extract reads the source, transform parses and renames fields, load writes to storage, buffer queues events.</span>
  </figure>
</template>
