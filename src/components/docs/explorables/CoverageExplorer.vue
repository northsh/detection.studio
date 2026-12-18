<script setup lang="ts">
/**
 * The Prologue's opening picture: what happens, what is logged, what rules
 * read, and an attack path through all three. Focus moves softly from one
 * idea to the next on its own until the reader takes the controls.
 */
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ChevronLeft, ChevronRight } from "lucide-vue-next";
import Explorable from "./Explorable.vue";
import { EXCLUSION, LOGS, PATH, RULES, STORY, VIEW, WORLD, ZONE_LABELS, type Focus } from "@/lib/explorables/coverage";

const index = ref(0);
const story = computed(() => STORY[index.value]);
const focus = computed<Focus>(() => story.value.focus);

// Gentle autoplay: stops for good once the reader clicks, and never runs with reduced motion
let timer: ReturnType<typeof setInterval> | undefined;
const paused = ref(false);
function stop() {
  if (timer) clearInterval(timer);
  timer = undefined;
}
onMounted(() => {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  timer = setInterval(() => {
    if (!paused.value) index.value = (index.value + 1) % STORY.length;
  }, 6500);
});
onBeforeUnmount(stop);
function go(i: number) {
  stop();
  index.value = (i + STORY.length) % STORY.length;
}

/** Opacity of each layer: the idea in focus stands out, the rest stays as context */
const seen = computed(() => STORY.findIndex((s) => s.focus === focus.value));
const at = (f: Focus) => STORY.findIndex((s) => s.focus === f);
const layer = (f: Focus) => (focus.value === f ? 1 : seen.value > at(f) ? 0.45 : 0.12);
const pathShown = computed(() => seen.value >= at("path"));
function stepOpacity(zone: string) {
  if (!pathShown.value) return 0;
  if (focus.value === "hide") return zone === "caught" ? 0.3 : 1;
  if (focus.value === "caught") return zone === "caught" ? 1 : 0.3;
  return 1;
}
const showLabels = computed(() => focus.value === "path" || focus.value === "hide" || focus.value === "caught");
const linePoints = PATH.map((s) => `${s.x},${s.y}`).join(" ");
</script>

<template>
  <Explorable title="Where detection happens" test-id="coverage-explorer">
    <template #controls>
      <div class="flex items-center gap-1">
        <button type="button" class="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground" aria-label="Previous" @click="go(index - 1)">
          <ChevronLeft class="size-4" />
        </button>
        <button
          v-for="(s, i) in STORY"
          :key="s.focus"
          type="button"
          class="h-1.5 rounded-full transition-all duration-500"
          :class="i === index ? 'w-5 bg-foreground/70' : 'w-1.5 bg-foreground/20 hover:bg-foreground/40'"
          :aria-label="s.title"
          :aria-current="i === index ? 'step' : undefined"
          @click="go(i)"
        ></button>
        <button type="button" class="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground" aria-label="Next" @click="go(index + 1)">
          <ChevronRight class="size-4" />
        </button>
      </div>
    </template>

    <div @mouseenter="paused = true" @mouseleave="paused = false" @focusin="paused = true">
      <svg :viewBox="`0 0 ${VIEW.width} ${VIEW.height}`" class="block w-full" role="img" :aria-label="story.title">
        <defs>
          <pattern id="coverage-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <line x1="0" y1="0" x2="0" y2="6" class="stroke-foreground/50" stroke-width="1.5" />
          </pattern>
        </defs>

        <!-- All activity -->
        <g class="layer" :style="{ opacity: layer('world') }">
          <rect v-bind="WORLD" class="fill-muted/40 stroke-border" stroke-width="1.5" />
          <text :x="WORLD.x + 16" :y="WORLD.y + 26" class="fill-muted-foreground text-[13px]">Activity in the organisation</text>
        </g>

        <!-- Events in the SIEM -->
        <g class="layer" :style="{ opacity: layer('logs') }">
          <ellipse v-bind="LOGS" class="fill-card stroke-foreground/40" stroke-width="1.5" />
          <text :x="LOGS.cx" :y="LOGS.cy + LOGS.ry - 14" text-anchor="middle" class="fill-muted-foreground text-[13px]">Events in your SIEM</text>
        </g>

        <!-- Events rules match, and an exclusion inside one -->
        <g class="layer" :style="{ opacity: layer('rules') }">
          <circle v-for="(c, i) in RULES" :key="i" v-bind="c" class="fill-sky-500/10 stroke-sky-600/60 dark:stroke-sky-400/60" stroke-width="1.5" />
          <circle v-bind="EXCLUSION" fill="url(#coverage-hatch)" class="stroke-foreground/50" stroke-width="1" stroke-dasharray="3 2" />
          <text :x="RULES[0].cx" :y="RULES[0].cy - RULES[0].r - 8" text-anchor="middle" class="fill-muted-foreground text-[13px]">Sigma rules</text>
          <text :x="EXCLUSION.cx + EXCLUSION.r + 6" :y="EXCLUSION.cy - EXCLUSION.r + 4" class="fill-muted-foreground text-[12px]">exclusion</text>
        </g>

        <!-- The attack path -->
        <g class="layer" :style="{ opacity: pathShown ? 1 : 0 }">
          <polyline :points="linePoints" fill="none" class="stroke-red-500/45" stroke-width="1.5" stroke-dasharray="4 4" />
          <g v-for="s in PATH" :key="s.label" class="layer" :style="{ opacity: stepOpacity(s.zone) }">
            <circle
              :cx="s.x"
              :cy="s.y"
              :r="s.zone === 'caught' && focus === 'caught' ? 9 : 6"
              class="transition-all duration-700"
              :class="s.zone === 'caught' && focus === 'caught' ? 'fill-red-600 stroke-foreground' : 'fill-red-500 stroke-card'"
              stroke-width="2"
            />
            <text
              v-if="showLabels"
              :x="s.x"
              :y="s.y + 22"
              text-anchor="middle"
              class="fill-foreground text-[12px] font-medium"
            >
              {{ s.label }}
            </text>
            <text
              v-if="focus === 'hide' || focus === 'caught'"
              :x="s.x"
              :y="s.y + 37"
              text-anchor="middle"
              class="fill-muted-foreground text-[11px]"
            >
              {{ ZONE_LABELS[s.zone] }}
            </text>
          </g>
        </g>
      </svg>
    </div>

    <template #caption>
      <p aria-live="polite">
        <span class="font-medium text-foreground">{{ story.title }}.</span>
        {{ story.text }}
      </p>
    </template>
  </Explorable>
</template>

<style scoped>
.layer {
  transition: opacity 700ms ease;
}
</style>
