<script setup lang="ts">
/** One box in a <Flow> diagram. */
import { computed } from "vue";
import { DOCS_ICONS } from "@/docs/icons";
import type { FlowStep } from "./Flow.vue";

const props = defineProps<{ step: FlowStep }>();

const STAGES = ["extract", "transform", "load", "buffer"] as const;

/** A step's icon: its own, or one guessed from what the label names */
const GUESSES: [RegExp, string][] = [
  [/splunk/i, "splunk"],
  [/elastic|kibana|logstash/i, "elastic"],
  [/loki|grafana|promtail|alloy/i, "loki"],
  [/sentinel|defender|kusto|kql|log analytics/i, "defender"],
  [/sqlite/i, "sqlite"],
  [/sigma|rules?\b|\.yml/i, "rule"],
  [/cloudflare|edge|waf/i, "edge"],
  [/s3|r2\b|bucket|index|table|data stream|storage|archive/i, "database"],
  [/cloudtrail|aws|azure|gcp|cloud|okta/i, "cloud"],
  [/agent|forwarder|beat|collector|syslog|relay|\buf\b|\bhf\b/i, "agent"],
  [/windows|host|event log|sysmon|machine|server|vm\b|appliance|firewall/i, "windows"],
  [/ci\b|github|actions|pull request/i, "ci"],
  [/pipeline/i, "pipeline"],
  [/filter/i, "filter"],
];
const icon = computed(() => {
  const key = props.step.icon ?? GUESSES.find(([re]) => re.test(`${props.step.label} ${props.step.sub ?? ""}`))?.[1];
  return key ? DOCS_ICONS[key] : undefined;
});
const stages = computed(() => STAGES.filter((s) => props.step.etl?.includes(s)).join(" · "));
</script>

<template>
  <div
    role="listitem"
    class="min-w-0 flex-auto self-stretch rounded-lg border px-2 py-2 text-center sm:basis-0"
    :class="step.accent ? 'border-primary/40 bg-primary/5' : 'bg-card'"
  >
    <component :is="icon.icon" v-if="icon" class="mx-auto mb-1 size-4" :class="icon.logo ? '' : 'text-muted-foreground'" aria-hidden="true" />
    <div class="text-sm font-medium [overflow-wrap:anywhere]">{{ step.label }}</div>
    <div v-if="step.sub" class="mt-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere]">{{ step.sub }}</div>
    <div v-if="stages" class="mt-1 text-xs text-foreground/70">{{ stages }}</div>
  </div>
</template>
