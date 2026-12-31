<script setup lang="ts">
/** The events that rules matched, in the order they were logged. While they play, each one opens raw and its rules follow */
import { nextTick, ref, useTemplateRef, watch } from "vue";
import { ChevronRight } from "lucide-vue-next";
import LevelMark from "@/components/workbench/LevelMark.vue";
import LabCommand from "./LabCommand.vue";
import { eventSummary, logName, type EventRow, type LabsRule } from "@/lib/labs";

const props = defineProps<{
  rows: EventRow[];
  rules: Record<string, LabsRule>;
  playing: boolean;
  /** Events logged so far, and those whose rules have come up */
  shown: number;
  answered: number;
}>();
const emit = defineEmits<{ rule: [id: string] }>();

const list = useTemplateRef<HTMLElement>("list");
const opened = ref<number>();
const height = ref<number>();

watch(
  () => props.playing,
  (on) => {
    // The card keeps its height, or the page below it would jump
    height.value = on ? Math.max(list.value?.offsetHeight ?? 0, 320) : undefined;
    if (!on) opened.value = undefined;
  },
);
watch(
  () => props.shown,
  async (shown) => {
    if (!props.playing) return;
    opened.value = shown ? shown - 1 : undefined;
    await nextTick();
    const row = list.value?.querySelector<HTMLElement>(":scope > li:last-child");
    if (list.value && row) list.value.scrollTop = row.offsetTop;
  },
);

const time = (at: number) => new Date(at * 1000).toISOString().slice(11, 23);
</script>

<template>
  <ol ref="list" class="relative max-h-96 overflow-y-auto border-y" :style="{ height: height && `${height}px` }" data-test-id="labs-events">
    <li v-for="(row, i) in rows.slice(0, shown)" :key="i" class="border-b last:border-b-0" :class="playing && 'motion-safe:animate-in motion-safe:fade-in'">
      <button
        type="button"
        class="grid w-full grid-cols-[0.875rem_minmax(0,1fr)] items-baseline gap-x-2.5 px-4 pt-2 pb-1.5 text-left hover:bg-muted/50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary"
        :aria-expanded="opened === i"
        @click="opened = opened === i ? undefined : i"
      >
        <ChevronRight class="size-3.5 self-center text-muted-foreground transition-transform duration-150" :class="opened === i && 'rotate-90'" />
        <span class="flex items-baseline gap-3 text-xs text-muted-foreground">
          <span class="font-mono">{{ time(row.at) }}</span>
          <span class="truncate">{{ logName(rules[row.rules[0]].log) }} {{ row.event.EventID ?? row.event.type }}</span>
        </span>
        <span v-if="opened !== i" class="col-start-2 mt-0.5 line-clamp-2 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]">{{
          eventSummary(row.event)
        }}</span>
      </button>
      <LabCommand v-if="opened === i" class="mr-4 mb-2 ml-10 max-h-56 rounded-md text-xs" :code="JSON.stringify(row.event, null, 2)" shell="json" />
      <ul v-if="i < answered" class="pb-2 pl-10" :class="playing && 'motion-safe:animate-in motion-safe:fade-in'">
        <li v-for="id in row.rules" :key="id">
          <button type="button" class="flex items-center gap-2 py-0.5 pr-4 text-left text-xs hover:underline" @click="emit('rule', id)">
            <LevelMark :level="rules[id].level" />{{ rules[id].title }}
          </button>
        </li>
      </ul>
    </li>
  </ol>
</template>
