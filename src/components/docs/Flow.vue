<script setup lang="ts">
/**
 * A path diagram: each step is a tinted icon tile with a short name, arrows carry
 * the protocol or action, and the steps that run on one system share a band.
 * Where the figure is wide enough the flow reads left to right. Phones, and flows too
 * long for the article, read down a rail, so a figure never scrolls sideways. Fan-outs
 * split side by side on the rail when their names fit, and stack as a tree otherwise.
 *
 * In markdown: <Flow :steps="[{ label: 'rules/', sub: 'Sigma YAML' }, { label: 'sigma convert', via: 'CI' }]" />
 * - `via` labels the arrow into a step.
 * - `group` puts consecutive steps with the same value in one band, such as the event
 *   log and the agent on one Windows host.
 * - `branches` fans a step out into separate destinations.
 * - `title` and `mode` (push, pull or both) add a header. `etl` marks a step's stages,
 *   shown as glyphs with a legend under the diagram.
 */
import { computed } from "vue";
import { DOCS_ICONS } from "@/docs/icons";
import FlowNode from "./FlowNode.vue";
import { ETL_GLYPHS, fitClasses, groupIcon, horizontalMinWidth, splitsSideBySide, type FlowStep } from "./flow";

export type { EtlStage, FlowStep } from "./flow";

const props = defineProps<{ steps: FlowStep[]; caption?: string; title?: string; mode?: "push" | "pull" | "both" }>();

const MODE = { push: "Push: the source sends", pull: "Pull: a collector polls", both: "Push and pull" };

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

const legend = computed(() => {
  const used = new Set(props.steps.flatMap((s) => [...(s.etl ?? []), ...(s.branches ?? []).flatMap((b) => b.etl ?? [])]));
  return ETL_GLYPHS.filter((g) => used.has(g.stage));
});

const fit = computed(() => fitClasses(horizontalMinWidth(props.steps)));

/**
 * Tile tops in the left-to-right layout. A band's name sits above its tiles, so with
 * bands every loose tile drops to the same line. The arrows run through the tiles' centres.
 */
const rowVars = computed(() => {
  const top = props.steps.some((s) => s.group) ? 48 : 36;
  return { "--flow-top": `${top}px`, "--flow-y": `${top + 20}px` };
});

const bandIcon = (group: string) => DOCS_ICONS[groupIcon(group)].icon;

/** Left offset of the centre of column i of n in a grid with an 8px gap */
const colCentre = (i: number, n: number) => `calc((100% - ${(n - 1) * 8}px) / ${n} * ${i + 0.5} + ${i * 8}px)`;
</script>

<template>
  <figure class="@container not-prose my-6 rounded-2xl border bg-card/40 p-4 sm:p-5" data-test-id="docs-flow">
    <figcaption v-if="title || mode" class="mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <span v-if="title" class="text-sm font-semibold">{{ title }}</span>
      <span v-if="mode" class="text-xs text-muted-foreground" data-test-id="flow-mode">{{ MODE[mode] }}</span>
    </figcaption>

    <!-- Left to right, where the figure is wide enough -->
    <div class="hidden items-start" :class="fit.row" :style="rowVars" role="list">
      <template v-for="(seg, si) in segments" :key="si">
        <div v-if="si > 0" class="flow-link" aria-hidden="true">
          <span v-if="seg.steps[0].via" class="flow-via">{{ seg.steps[0].via }}</span>
        </div>

        <div
          v-if="seg.group"
          class="flex min-w-0 flex-col rounded-2xl bg-muted/50 px-3 pb-3 pt-2 ring-1 ring-inset ring-border/70"
          :style="{ flex: `${seg.steps.length} 1 0%` }"
          data-test-id="flow-group"
        >
          <div class="flex h-6 min-w-0 items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            <component :is="bandIcon(seg.group)" class="size-3.5 shrink-0" aria-hidden="true" /><span class="truncate">{{ seg.group }}</span>
          </div>
          <div class="flex items-start pt-4" style="--flow-y: 20px">
            <template v-for="(step, i) in seg.steps" :key="i">
              <div v-if="i > 0" class="flow-link" aria-hidden="true">
                <span v-if="step.via" class="flow-via">{{ step.via }}</span>
              </div>
              <FlowNode :step="step" />
            </template>
          </div>
        </div>

        <div
          v-else-if="seg.steps[0].branches?.length"
          class="flex min-w-0 flex-col gap-3 self-start pt-[calc(var(--flow-top)-16px)]"
          style="flex: 1.3 1 0%"
          data-test-id="flow-branches"
        >
          <div v-for="(b, bi) in seg.steps[0].branches" :key="bi" class="flow-branch pl-4">
            <FlowNode :step="b" layout="row" />
          </div>
        </div>

        <div v-else class="flex min-w-0 flex-1 basis-0 pt-[var(--flow-top)]">
          <FlowNode :step="seg.steps[0]" />
        </div>
      </template>
    </div>

    <!-- Down a rail: phones, and flows too long for the article -->
    <div class="flex flex-col" :class="fit.rail" role="list">
      <template v-for="(seg, si) in segments" :key="si">
        <div v-if="si > 0" class="flow-rail" :class="{ 'flow-rail-via': seg.steps[0].via, 'flow-rail-open': seg.steps[0].branches?.length }" aria-hidden="true">
          <span class="flow-rail-line" /><span v-if="seg.steps[0].via" class="flow-via-rail">{{ seg.steps[0].via }}</span>
        </div>

        <div v-if="seg.group" class="rounded-2xl bg-muted/50 px-3 pb-3 pt-2 ring-1 ring-inset ring-border/70" data-test-id="flow-group">
          <div class="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            <component :is="bandIcon(seg.group)" class="size-3.5 shrink-0" aria-hidden="true" />{{ seg.group }}
          </div>
          <template v-for="(step, i) in seg.steps" :key="i">
            <div v-if="i > 0" class="flow-rail flow-rail-in" :class="{ 'flow-rail-via': step.via }" aria-hidden="true">
              <span class="flow-rail-line" /><span v-if="step.via" class="flow-via-rail">{{ step.via }}</span>
            </div>
            <FlowNode :step="step" layout="row" />
          </template>
        </div>

        <div v-else-if="seg.steps[0].branches?.length && splitsSideBySide(seg.steps[0].branches)" class="px-3" data-test-id="flow-branches">
          <div class="relative h-5" aria-hidden="true">
            <span
              class="flow-fan absolute top-0 h-[var(--flow-w)]"
              :style="{
                left: 'calc(20px - var(--flow-w) / 2)',
                right: `calc(100% - ${colCentre(seg.steps[0].branches.length - 1, seg.steps[0].branches.length)} - var(--flow-w) / 2)`,
              }"
            />
            <span
              v-for="(_, bi) in seg.steps[0].branches"
              :key="bi"
              class="flow-drop absolute inset-y-0"
              :style="{ left: colCentre(bi, seg.steps[0].branches.length) }"
            />
          </div>
          <div class="grid gap-2" :style="{ gridTemplateColumns: `repeat(${seg.steps[0].branches.length}, minmax(0, 1fr))` }">
            <div v-for="(b, bi) in seg.steps[0].branches" :key="bi" class="rounded-xl bg-muted/40 px-1.5 py-2.5 ring-1 ring-inset ring-border/60">
              <FlowNode :step="b" />
            </div>
          </div>
        </div>

        <div v-else-if="seg.steps[0].branches?.length" class="flex flex-col gap-2 pl-8" data-test-id="flow-branches">
          <div v-for="(b, bi) in seg.steps[0].branches" :key="bi" class="flow-branch flow-branch-tree pl-4">
            <FlowNode :step="b" layout="row" />
          </div>
        </div>

        <div v-else class="px-3">
          <FlowNode :step="seg.steps[0]" layout="row" />
        </div>
      </template>
    </div>

    <div v-if="legend.length || caption" class="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 border-t pt-3 text-[11px] text-muted-foreground">
      <span v-for="g in legend" :key="g.stage" class="inline-flex items-center gap-1"
        ><component :is="g.icon" class="size-3.5" aria-hidden="true" />{{ g.label.split(":")[0] }}</span
      >
      <span v-if="caption" class="basis-full text-xs">{{ caption }}</span>
    </div>
  </figure>
</template>

<style scoped>
figure {
  --flow-line: color-mix(in oklab, var(--muted-foreground) 60%, transparent);
  /* One stroke width for every line and arrowhead, so connectors join cleanly */
  --flow-w: 2px;
}

/* Left-to-right arrow: a line through the tiles' centres, its label above it */
.flow-link {
  position: relative;
  flex: 0.55 1 0%;
  min-width: 2.75rem;
  max-width: 7rem;
  align-self: stretch;
  color: var(--muted-foreground);
}
.flow-link::before {
  content: "";
  position: absolute;
  top: var(--flow-y);
  left: 6px;
  right: 7px;
  border-top: var(--flow-w) solid var(--flow-line);
}
.flow-link::after {
  content: "";
  position: absolute;
  top: var(--flow-y);
  right: 6px;
  width: 8px;
  height: 8px;
  border-top: var(--flow-w) solid var(--flow-line);
  border-right: var(--flow-w) solid var(--flow-line);
  transform: rotate(45deg);
  transform-origin: top right;
}
/* Arrow captions recede: fainter than the steps' sub labels, and in italics */
.flow-via,
.flow-via-rail {
  color: color-mix(in oklab, var(--muted-foreground) 65%, transparent);
  font-style: italic;
}
.flow-via {
  position: absolute;
  bottom: calc(100% - var(--flow-y) + 5px);
  left: 2px;
  right: 2px;
  text-align: center;
  font-size: 11px;
  line-height: 1.25;
  text-wrap: balance;
  overflow-wrap: break-word;
}

/* Fan-out drawn as a tree: a spine down the left, a tick into each destination's tile */
.flow-branch {
  --gap: 0.75rem;
  position: relative;
}
.flow-branch-tree {
  --gap: 0.5rem;
}
.flow-branch::before {
  content: "";
  position: absolute;
  left: calc(var(--flow-w) / -2);
  top: calc(var(--gap) * -1);
  bottom: 0;
  border-left: var(--flow-w) solid var(--flow-line);
}
.flow-branch:first-child::before {
  top: 20px;
}
.flow-branch-tree:first-child::before {
  top: 0;
}
.flow-branch:last-child::before {
  bottom: auto;
  height: calc(20px + var(--gap));
}
.flow-branch:first-child:last-child::before {
  height: 0;
}
.flow-branch-tree:first-child:last-child::before {
  height: 20px;
}
.flow-branch::after {
  content: "";
  position: absolute;
  left: 0;
  top: 20px;
  width: 0.75rem;
  border-top: var(--flow-w) solid var(--flow-line);
}

/* Rail arrow: a short line down the tiles' column, its label beside it */
.flow-rail {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  min-height: 1.5rem;
  padding: 0 0 0 0.75rem;
  color: var(--muted-foreground);
}
.flow-rail-in {
  padding-left: 0;
}
/* An arrow with a caption gets more length, so the caption has room above and below */
.flow-rail-via {
  min-height: 3rem;
}
.flow-via-rail {
  padding-block: 0.25rem;
}
/* One connector from tile to tile, under the centre of the 2.5rem tile, with its label just right of it */
.flow-rail-line {
  position: relative;
  flex: none;
  width: 1.5rem;
  align-self: stretch;
}
.flow-rail-line::before {
  content: "";
  position: absolute;
  top: 0;
  bottom: 1px;
  left: calc(1.25rem - var(--flow-w) / 2);
  border-left: var(--flow-w) solid var(--flow-line);
}
/* The tip of the head meets the next tile */
.flow-rail-line::after,
.flow-drop::after {
  content: "";
  position: absolute;
  bottom: 2px;
  left: calc(1.25rem - 4px);
  width: 8px;
  height: 8px;
  border-right: var(--flow-w) solid var(--flow-line);
  border-bottom: var(--flow-w) solid var(--flow-line);
  transform: rotate(45deg);
  transform-origin: center;
}
/* Into a fan-out the rail runs on into the crossbar, and each branch gets the head */
.flow-rail-open .flow-rail-line::before {
  bottom: 0;
}
.flow-rail-open .flow-rail-line::after {
  display: none;
}
.flow-drop {
  width: 0;
}
.flow-drop::before {
  content: "";
  position: absolute;
  top: 0;
  bottom: 1px;
  left: calc(var(--flow-w) / -2);
  border-left: var(--flow-w) solid var(--flow-line);
}
.flow-drop::after {
  left: -4px;
}
.flow-via-rail {
  min-width: 0;
  font-size: 12px;
  line-height: 1.3;
  overflow-wrap: break-word;
}
.flow-fan {
  background: var(--flow-line);
}
</style>
