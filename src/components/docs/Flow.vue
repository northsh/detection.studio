<script setup lang="ts">
/**
 * A small left-to-right flow of steps, stacked vertically on narrow screens.
 * In markdown: <Flow :steps="[{ label: 'rules/', sub: 'Sigma YAML' }, { label: 'sigma convert', code: true }]" />
 * An edge label (`via`) sits on the arrow into its step.
 * For log paths, `title` and `mode` add a header with a push or pull badge, and
 * each step can list the ETL stages it performs in `etl`.
 */
import { computed } from "vue";
import { DOCS_ICONS } from "@/docs/icons";

export type EtlStage = "extract" | "transform" | "load" | "buffer";

export interface FlowStep {
  label: string;
  /** A second, muted line */
  sub?: string;
  /** Kept for old pages: labels are never monospace now */
  code?: boolean;
  /** An icon from src/docs/icons.ts; guessed from the label when left out */
  icon?: string;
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

/** A step's icon: its own, or one guessed from what the label names */
const GUESSES: [RegExp, string][] = [
  [/splunk/i, "splunk"],
  [/elastic|kibana|logstash/i, "elastic"],
  [/loki|grafana|promtail|alloy/i, "loki"],
  [/sentinel|defender|kusto|kql/i, "defender"],
  [/sqlite/i, "sqlite"],
  [/sigma|rules?\b|\.yml/i, "rule"],
  [/cloudflare|edge|waf/i, "edge"],
  [/s3|bucket|index|table|data stream|storage|archive/i, "database"],
  [/cloudtrail|aws|azure|gcp|cloud|okta/i, "cloud"],
  [/agent|forwarder|beat|collector|syslog|\buf\b|\bhf\b/i, "agent"],
  [/windows|host|event log|sysmon|machine|server|vm\b/i, "windows"],
  [/ci\b|github|actions|pull request/i, "ci"],
  [/pipeline/i, "pipeline"],
  [/filter/i, "filter"],
];
function iconOf(step: FlowStep) {
  const key = step.icon ?? GUESSES.find(([re]) => re.test(`${step.label} ${step.sub ?? ""}`))?.[1];
  return key ? DOCS_ICONS[key] : undefined;
}
</script>

<template>
  <figure class="not-prose my-6" :class="title ? 'border-t pt-3' : ''" data-test-id="docs-flow">
    <div v-if="title || mode" class="mb-3 flex flex-wrap items-center gap-2">
      <span v-if="title" class="text-sm font-medium">{{ title }}</span>
      <span v-if="mode" class="ml-auto rounded-md bg-muted px-1.5 py-0.5 text-xs font-medium text-muted-foreground" data-test-id="flow-mode">{{ MODE[mode] }}</span>
    </div>
    <div class="flex flex-col items-stretch sm:flex-row sm:items-center" role="list">
      <template v-for="(step, i) in steps" :key="i">
        <div v-if="i > 0" aria-hidden="true" class="flex shrink-0 items-center justify-center gap-1.5 py-1 text-muted-foreground sm:w-14 sm:flex-col sm:gap-1 sm:px-1 sm:py-0">
          <span v-if="step.via" class="text-center text-xs leading-tight">{{ step.via }}</span>
          <svg class="size-4 rotate-90 sm:rotate-0" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
            <path d="M2 8h11M9 4l4 4-4 4" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
        <div
          role="listitem"
          class="min-w-0 flex-auto self-stretch rounded-lg border px-2 py-2 text-center sm:basis-0"
          :class="step.accent ? 'border-primary/40 bg-primary/5' : 'bg-card'"
        >
          <component
            :is="iconOf(step)!.icon"
            v-if="iconOf(step)"
            class="mx-auto mb-1 size-4"
            :class="iconOf(step)!.logo ? '' : 'text-muted-foreground'"
            aria-hidden="true"
          />
          <div class="text-sm font-medium [overflow-wrap:anywhere]">{{ step.label }}</div>
          <div v-if="step.sub" class="mt-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere]">{{ step.sub }}</div>
          <div v-if="step.etl?.length" class="mt-1 text-xs text-foreground/70">{{ stagesOf(step).map((s) => s.label).join(" · ") }}</div>
        </div>
      </template>
    </div>
    <figcaption v-if="caption" class="mt-2 text-center text-xs text-muted-foreground">{{ caption }}</figcaption>
    <span v-if="hasEtl" class="sr-only">Stages: extract reads the source, transform parses and renames fields, load writes to storage, buffer queues events.</span>
  </figure>
</template>
