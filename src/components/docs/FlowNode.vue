<script setup lang="ts">
/**
 * One step of a <Flow>: a tinted icon tile with the step's name under it ("column",
 * desktop) or beside it ("row", the mobile rail). ETL stages show as small glyphs,
 * explained once in the diagram's legend. Labels may wrap after `_ . / -` and at a
 * camelCase hump, so a code name wraps at a seam instead of overflowing its column.
 */
import { computed } from "vue";
import { DOCS_ICONS } from "@/docs/icons";
import { breakParts, ETL_GLYPHS, guessIcon, type FlowStep } from "./flow";

const props = withDefaults(defineProps<{ step: FlowStep; layout?: "column" | "row" }>(), { layout: "column" });

const icon = computed(() => DOCS_ICONS[props.step.icon ?? guessIcon(props.step) ?? "pipeline"]);
const label = computed(() => breakParts(props.step.label));
const sub = computed(() => (props.step.sub ? breakParts(props.step.sub) : []));
const stages = computed(() => ETL_GLYPHS.filter((g) => props.step.etl?.includes(g.stage)));
</script>

<template>
  <div
    role="listitem"
    class="flow-node min-w-0"
    :class="[
      layout === 'column' ? 'flex flex-1 basis-0 flex-col items-center text-center' : 'flex items-center gap-3 text-left',
      /* Room for the accent ring, so the rail's arrowhead stops short of it */
      layout === 'row' && step.accent ? 'mt-1.5' : '',
    ]"
  >
    <span
      class="relative inline-flex size-10 shrink-0 items-center justify-center rounded-xl ring-1 ring-inset"
      :class="[icon.tint, step.accent ? 'shadow-[0_0_0_3px_var(--background),0_0_0_5px_var(--primary)]' : '']"
    >
      <component :is="icon.icon" class="size-5" aria-hidden="true" />
    </span>
    <span class="min-w-0" :class="layout === 'column' ? 'mt-2 block w-full' : 'block'">
      <span class="flow-text block text-[13px] font-semibold leading-tight text-foreground"
        ><template v-for="(part, i) in label" :key="i"><wbr v-if="i" />{{ part }}</template
        ><!-- On the rail the stage glyphs ride on the name's line, so a step stays as tall as its tile -->
        <span v-if="layout === 'row' && stages.length" class="ml-1.5 inline-flex gap-1 align-[-2px] font-normal text-muted-foreground">
          <span v-for="g in stages" :key="g.stage" :title="g.label" class="inline-flex"
            ><component :is="g.icon" class="size-3.5" aria-hidden="true" /><span class="sr-only">{{ g.label }}</span></span
          >
        </span></span
      >
      <span v-if="sub.length" class="flow-text mt-0.5 block text-xs leading-snug text-muted-foreground"
        ><template v-for="(part, i) in sub" :key="i"><wbr v-if="i" />{{ part }}</template></span
      >
      <span v-if="layout === 'column' && stages.length" class="mt-1 flex justify-center gap-1 text-muted-foreground">
        <span v-for="g in stages" :key="g.stage" :title="g.label" class="inline-flex"
          ><component :is="g.icon" class="size-3.5" aria-hidden="true" /><span class="sr-only">{{ g.label }}</span></span
        >
      </span>
    </span>
  </div>
</template>

<style scoped>
.flow-text {
  text-wrap: balance;
  /* Last resort for a word wider than its column: wrap it rather than overlap the next step */
  overflow-wrap: break-word;
}
</style>
