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

const STAGES: { id: EtlStage; label: string }[] = [
  { id: "extract", label: "extract" },
  { id: "transform", label: "transform" },
  { id: "load", label: "load" },
  { id: "buffer", label: "buffer" },
];
const stagesOf = (step: FlowStep) => STAGES.filter((s) => step.etl?.includes(s.id));
const hasEtl = computed(() => props.steps.some((s) => s.etl?.length));
const MODE = { push: "push", pull: "pull", both: "push and pull" };
</script>

<template>
  <figure class="not-prose my-6" :class="title ? 'border-t pt-3' : ''" data-test-id="docs-flow">
    <div v-if="title || mode" class="mb-3 flex flex-wrap items-center gap-2">
      <span v-if="title" class="text-sm font-medium">{{ title }}</span>
      <span v-if="mode" class="ml-auto font-mono text-[11px] text-muted-foreground" data-test-id="flow-mode">{{ MODE[mode] }}</span>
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
          <div v-if="step.etl?.length" class="mt-1 font-mono text-[10.5px] text-foreground/70">{{ stagesOf(step).map((s) => s.label).join(" · ") }}</div>
        </div>
      </template>
    </div>
    <figcaption v-if="caption" class="mt-2 text-center text-xs text-muted-foreground">{{ caption }}</figcaption>
    <span v-if="hasEtl" class="sr-only">Stages: extract reads the source, transform parses and renames fields, load writes to storage, buffer queues events.</span>
  </figure>
</template>
