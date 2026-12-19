<script setup lang="ts">
/**
 * The three-circle coverage model. Each switch turns on a real failure that
 * shrinks one circle, and the shared centre shrinks with it. The status list
 * keeps reporting zero errors throughout, because none of these failures
 * raises one. Controls sit beside the drawing on wide screens and under it on
 * phones. Reduced motion turns the resizing transitions off.
 */
import { computed, ref, useId } from "vue";
import Explorable from "./Explorable.vue";
import {
  BASE,
  CIRCLE_LABELS,
  FAILURES,
  REGION_LABELS,
  VIEW,
  circlesWith,
  coveragePercent,
  measure,
  type CircleId,
  type FailureId,
  type Region,
} from "@/lib/explorables/threeCircles";

/** Active failures, in the order the reader turned them on */
const active = ref<FailureId[]>([]);
const isOn = (id: FailureId) => active.value.includes(id);
function toggle(id: FailureId) {
  active.value = isOn(id) ? active.value.filter((x) => x !== id) : [...active.value, id];
}

const circles = computed(() => circlesWith(active.value));
const regions = computed(() => measure(circles.value));
const percent = computed(() => coveragePercent(active.value));
const ids: CircleId[] = ["attackers", "logs", "rules"];
const shrunk = (id: CircleId) => circles.value[id].r < BASE[id].r;
const lines = computed(() => active.value.map((id) => FAILURES.find((f) => f.id === id)!.caption));

const uid = useId();
const clip = (name: string) => `tc-${uid}-${name}`;
const url = (name: string) => `url(#${clip(name)})`;

const summary = computed(
  () =>
    `Three overlapping circles: ${ids.map((id) => CIRCLE_LABELS[id].text.replace("\n", " ").toLowerCase()).join(", ")}. ` +
    `Real coverage, where all three overlap, is ${percent.value}% of its starting size.`,
);
const regionKeys = Object.keys(REGION_LABELS) as Region[];
</script>

<template>
  <Explorable title="Three circles of coverage" test-id="three-circles-explorer">
    <div class="grid items-center gap-5 px-4 py-5 sm:grid-cols-[minmax(0,1fr)_15rem]">
      <svg :viewBox="`0 0 ${VIEW.width} ${VIEW.height}`" class="mx-auto block h-auto w-full max-w-md font-sans" role="img" :aria-label="summary">
        <defs>
          <pattern :id="clip('hatch')" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <line x1="0" y1="0" x2="0" y2="6" class="stroke-rose-500/70" stroke-width="1.5" />
          </pattern>
          <clipPath :id="clip('a0')"><circle v-bind="BASE.attackers" /></clipPath>
          <clipPath :id="clip('l0')"><circle v-bind="BASE.logs" /></clipPath>
          <clipPath :id="clip('a')"><circle class="grow" :cx="circles.attackers.cx" :cy="circles.attackers.cy" :r="circles.attackers.r" /></clipPath>
          <clipPath :id="clip('l')"><circle class="grow" :cx="circles.logs.cx" :cy="circles.logs.cy" :r="circles.logs.r" /></clipPath>
        </defs>

        <!-- Each circle, with its healthy size as a dashed outline once it shrinks -->
        <g v-for="id in ids" :key="id">
          <circle v-if="shrunk(id)" v-bind="BASE[id]" fill="none" class="stroke-foreground/30" stroke-width="1" stroke-dasharray="4 3" />
          <circle :cx="circles[id].cx" :cy="circles[id].cy" :r="circles[id].r" class="grow fill-foreground/[0.04] stroke-foreground/55" stroke-width="1.5" />
        </g>

        <!-- Coverage lost: the healthy centre, hatched, under the centre that is left -->
        <g :clip-path="url('a0')">
          <g :clip-path="url('l0')">
            <circle v-bind="BASE.rules" :fill="`url(#${clip('hatch')})`" />
          </g>
        </g>
        <g :clip-path="url('a')">
          <g :clip-path="url('l')">
            <circle :cx="circles.rules.cx" :cy="circles.rules.cy" :r="circles.rules.r" class="grow fill-foreground/25" />
          </g>
        </g>

        <!-- Circle names, outside the circles -->
        <text
          v-for="id in ids"
          :key="`label-${id}`"
          :x="CIRCLE_LABELS[id].x"
          :y="CIRCLE_LABELS[id].y"
          :text-anchor="CIRCLE_LABELS[id].anchor"
          font-size="13"
          class="fill-foreground font-semibold"
        >
          <tspan v-for="(line, i) in CIRCLE_LABELS[id].text.split('\n')" :key="i" :x="CIRCLE_LABELS[id].x" :dy="i === 0 ? 0 : 16">{{ line }}</tspan>
        </text>

        <!-- Region names, at the middle of each region -->
        <template v-for="r in regionKeys" :key="r">
          <text
            v-if="regions[r].centroid"
            :x="regions[r].centroid!.x"
            :y="regions[r].centroid!.y + 4"
            text-anchor="middle"
            :font-size="r === 'centre' ? 12 : 11"
            :class="r === 'centre' ? 'fill-foreground font-semibold' : 'fill-muted-foreground'"
            paint-order="stroke"
            stroke-width="4"
            stroke-linejoin="round"
            style="stroke: var(--card)"
          >
            {{ REGION_LABELS[r] }}
          </text>
        </template>
      </svg>

      <div class="space-y-4 text-sm">
        <fieldset class="space-y-2">
          <legend class="mb-2 text-xs font-medium text-muted-foreground">Failures</legend>
          <button
            v-for="f in FAILURES"
            :key="f.id"
            type="button"
            role="switch"
            :aria-checked="isOn(f.id)"
            class="flex w-full items-center gap-3 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-muted"
            :data-test-id="`three-circles-${f.id}`"
            @click="toggle(f.id)"
          >
            <span class="relative h-4 w-7 shrink-0 rounded-full transition-colors" :class="isOn(f.id) ? 'bg-rose-500' : 'bg-foreground/20'">
              <span class="knob absolute top-0.5 size-3 rounded-full bg-background" :class="isOn(f.id) ? 'left-3.5' : 'left-0.5'"></span>
            </span>
            <span :class="isOn(f.id) ? 'font-medium' : ''">{{ f.label }}</span>
          </button>
        </fieldset>

        <dl class="grid grid-cols-[1fr_auto] gap-x-3 gap-y-1 border-t pt-3 text-xs">
          <dt class="text-muted-foreground">Rule errors</dt>
          <dd class="font-mono tabular-nums">0</dd>
          <dt class="text-muted-foreground">Ingestion errors</dt>
          <dd class="font-mono tabular-nums">0</dd>
          <dt class="text-muted-foreground">Real coverage</dt>
          <dd class="font-mono tabular-nums" :class="percent < 100 ? 'font-semibold text-rose-600 dark:text-rose-400' : ''">{{ percent }}%</dd>
        </dl>
      </div>
    </div>

    <template #caption>
      <div aria-live="polite">
        <p v-if="!lines.length">Real coverage is the centre, where all three circles overlap. Turn on a failure to see what it removes.</p>
        <p v-for="line in lines" :key="line">{{ line }}</p>
      </div>
    </template>
  </Explorable>
</template>

<style scoped>
.grow {
  transition: r 600ms ease;
}
.knob {
  transition: left 200ms ease;
}
@media (prefers-reduced-motion: reduce) {
  .grow,
  .knob {
    transition: none;
  }
}
</style>
