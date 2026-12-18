<script setup lang="ts">
/**
 * A small left-to-right flow of steps, stacked vertically on narrow screens.
 * In markdown: <Flow :steps="[{ label: 'rules/', sub: 'Sigma YAML' }, { label: 'sigma convert' }]" />
 * - `via` labels the arrow into a step.
 * - `group` draws consecutive steps with the same value inside one labelled box,
 *   such as the event log and the agent on one Windows host.
 * - `branches` fans a step out into separate boxes, one per destination.
 * - `title` and `mode` add a header with a push or pull badge; `etl` lists a step's stages.
 */
import { computed } from "vue";
import FlowBox from "./FlowBox.vue";
import FlowArrow from "./FlowArrow.vue";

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
  /** The system this step runs on; consecutive steps with the same group share a box */
  group?: string;
  /** Separate destinations this step fans out to, drawn as stacked boxes in place of this one */
  branches?: Omit<FlowStep, "branches" | "group" | "via">[];
}

const props = defineProps<{ steps: FlowStep[]; caption?: string; title?: string; mode?: "push" | "pull" | "both" }>();

const MODE = { push: "push", pull: "pull", both: "push and pull" };
const hasEtl = computed(() => props.steps.some((s) => s.etl?.length || s.branches?.some((b) => b.etl?.length)));

/** Consecutive steps that share a group, or single ungrouped steps */
const segments = computed(() => {
  const out: { group?: string; steps: FlowStep[] }[] = [];
  for (const step of props.steps) {
    const last = out[out.length - 1];
    if (step.group && last?.group === step.group) last.steps.push(step);
    else out.push({ group: step.group, steps: [step] });
  }
  return out;
});
</script>

<template>
  <figure class="not-prose my-6" :class="title ? 'border-t pt-3' : ''" data-test-id="docs-flow">
    <div v-if="title || mode" class="mb-3 flex flex-wrap items-center gap-2">
      <span v-if="title" class="text-sm font-medium">{{ title }}</span>
      <span v-if="mode" class="ml-auto rounded-md bg-muted px-1.5 py-0.5 text-xs font-medium text-muted-foreground" data-test-id="flow-mode">{{ MODE[mode] }}</span>
    </div>
    <div class="flex flex-col items-stretch sm:flex-row sm:items-center" role="list">
      <template v-for="(seg, si) in segments" :key="si">
        <FlowArrow v-if="seg.group && si > 0" :via="seg.steps[0].via" />
        <div
          v-if="seg.group"
          class="flex min-w-0 flex-col self-stretch rounded-xl border border-dashed px-2 pb-2 pt-1.5"
          :style="{ flex: `${seg.steps.length} 1 0%` }"
          data-test-id="flow-group"
        >
          <div class="pb-1.5 text-left text-xs font-medium text-muted-foreground">{{ seg.group }}</div>
          <div class="flex flex-1 flex-col items-stretch sm:flex-row sm:items-center">
            <template v-for="(step, i) in seg.steps" :key="i">
              <FlowArrow v-if="i > 0" :via="step.via" />
              <FlowBox :step="step" />
            </template>
          </div>
        </div>
        <template v-else>
          <template v-for="(step, i) in seg.steps" :key="i">
            <FlowArrow v-if="si > 0" :via="step.via" />
            <div v-if="step.branches?.length" class="flex min-w-0 flex-auto flex-col gap-2 self-stretch sm:basis-0" data-test-id="flow-branches">
              <FlowBox v-for="(b, bi) in step.branches" :key="bi" :step="b" />
            </div>
            <FlowBox v-else :step="step" />
          </template>
        </template>
      </template>
    </div>
    <figcaption v-if="caption" class="mt-2 text-center text-xs text-muted-foreground">{{ caption }}</figcaption>
    <span v-if="hasEtl" class="sr-only">Stages: extract reads the source, transform parses and renames fields, load writes to storage, buffer queues events.</span>
  </figure>
</template>
