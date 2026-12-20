<script setup lang="ts">
/**
 * A path diagram. layoutFlow() places every tile, line of text and stroke; this
 * component only draws the scenes, one per range of widths, and container queries
 * show the scene for the figure's width. Nothing here measures or wraps text, so
 * what the tests check is what the page shows.
 *
 * In markdown: <Flow title="..." :steps="[{ label: 'rules/', kind: 'file', sub: 'Sigma YAML' }, { label: 'sigma convert', kind: 'process', via: 'CI' }]" />
 * - `kind` picks the step's outline (shapes.ts); no two kinds look alike, and the key lists those used.
 * - `icon` adds a brand logo inside the outline.
 * - `via` labels the arrow into a step.
 * - `group` puts consecutive steps with the same value in one dashed boundary.
 * - `branches` fans a step out into separate destinations, or in from separate sources.
 * - `mode` (push, pull or both) and `caption` add a note; `etl` marks a step's stages.
 */
import { computed, inject } from "vue";
import { ETL_GLYPHS, ICONS, type IconResolver } from "./icons";
import { layoutFlow, MAX_WIDTH, RAIL_WIDTHS } from "./layout";
import { KINDS, SHAPES } from "./shapes";
import type { FlowStep, NodeKind, TextRole, X } from "./types";

const props = defineProps<{ steps: FlowStep[]; caption?: string; title?: string; mode?: "push" | "pull" | "both" }>();

const MODE = { push: "Push: the source sends", pull: "Pull: a collector polls", both: "Push and pull" };

const resolve = inject(ICONS, (() => undefined) as IconResolver);
const icon = (key?: string) => (key ? resolve(key) : undefined);

const scenes = computed(() => layoutFlow(props.steps));

const drawn = computed(() => props.steps.flatMap((s) => (s.branches?.length ? s.branches : [s])));

/** The key: each kind of step drawn, then each ETL stage marked */
const kinds = computed(() => KINDS.filter((k) => drawn.value.some((s) => s.kind === k)));
const legend = computed(() => {
  const used = new Set(drawn.value.flatMap((s) => s.etl ?? []));
  return ETL_GLYPHS.filter((g) => used.has(g.stage));
});
const shapeOf = (kind?: NodeKind) => (kind ? SHAPES[kind] : undefined);

/* Container-query classes, written out for Tailwind, for each width a scene can start or end at */
const SHOW: Record<number, string> = {
  320: "@min-[320px]:block",
  460: "@min-[460px]:block",
  580: "@min-[580px]:block",
  684: "@min-[684px]:block",
};
const HIDE: Record<number, string> = {
  320: "@min-[320px]:hidden",
  460: "@min-[460px]:hidden",
  580: "@min-[580px]:hidden",
  684: "@min-[684px]:hidden",
};
const shown = ([lo, hi]: [number, number]) => [lo === RAIL_WIDTHS[0] ? "block" : `hidden ${SHOW[lo]}`, hi < MAX_WIDTH ? HIDE[hi] : ""].join(" ");

const left = (x: X, shift = 0) => `calc(${+(x.p * 100).toFixed(4)}% + ${+(x.o + shift).toFixed(2)}px)`;
const span = (a: X, b: X) => `calc(${+((b.p - a.p) * 100).toFixed(4)}% + ${+(b.o - a.o).toFixed(2)}px)`;

const TEXT: Record<TextRole, string> = {
  label: "text-[13px] font-semibold leading-[16.25px] text-foreground",
  sub: "text-xs leading-[16.5px] text-muted-foreground",
  via: "flow-via text-[11px] leading-[13.75px]",
  band: "text-[11px] font-semibold uppercase leading-4 tracking-wider text-muted-foreground",
};
</script>

<template>
  <figure class="@container not-prose my-6 rounded-2xl border bg-card/40 p-4 sm:p-5" data-test-id="docs-flow">
    <figcaption v-if="title || mode" class="mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <span v-if="title" class="text-sm font-semibold">{{ title }}</span>
      <span v-if="mode" class="text-xs text-muted-foreground" data-test-id="flow-mode">{{ MODE[mode] }}</span>
    </figcaption>

    <div
      v-for="(scene, si) in scenes"
      :key="si"
      class="flow-scene relative"
      :class="shown(scene.range)"
      :style="{ height: `${scene.height}px` }"
      :data-layout="scene.layout"
    >
      <div
        v-for="(b, bi) in scene.bands"
        :key="`b${bi}`"
        class="flow-band absolute rounded-xl"
        :style="{ left: left(b.left), width: span(b.left, b.right), top: `${b.top}px`, height: `${b.bottom - b.top}px` }"
        data-test-id="flow-group"
      />

      <!-- Strokes: each one straight, drawn as a thin box centred on its line -->
      <div
        v-for="(g, gi) in scene.segments"
        :key="`g${gi}`"
        class="flow-stroke absolute"
        aria-hidden="true"
        :style="
          g.y1 === g.y2
            ? { left: left(g.x1), width: span(g.x1, g.x2), top: `${g.y1 - 1}px`, height: '2px' }
            : { left: left(g.x1, -1), width: '2px', top: `${Math.min(g.y1, g.y2)}px`, height: `${Math.abs(g.y2 - g.y1)}px` }
        "
      />
      <div
        v-for="(h, hi) in scene.heads"
        :key="`h${hi}`"
        class="flow-head absolute size-2"
        :class="h.dir === 'right' ? 'flow-head-right' : 'flow-head-down'"
        aria-hidden="true"
        :style="h.dir === 'right' ? { left: left(h.x, -8), top: `${h.y - 4}px` } : { left: left(h.x, -4), top: `${h.y - 8}px` }"
      />

      <ul class="contents" :aria-label="title">
        <li
          v-for="t in scene.tiles"
          :key="t.id"
          class="flow-node absolute size-10"
          :class="{ 'flow-accent': t.accent }"
          :style="{ left: left(t.cx, -20), top: `${t.top}px` }"
          :data-kind="t.kind"
          :aria-label="[shapeOf(t.kind)?.name, t.step.label, t.step.sub].filter(Boolean).join(', ')"
        >
          <svg viewBox="0 0 40 40" class="absolute inset-0 size-10 overflow-visible" aria-hidden="true">
            <path :d="shapeOf(t.kind)?.d" />
          </svg>
          <component
            :is="icon(t.icon)?.icon"
            v-if="icon(t.icon) && shapeOf(t.kind)?.holdsIcon"
            class="absolute left-3 top-3 size-4"
            :class="icon(t.icon)?.logo ? '' : 'text-muted-foreground'"
            aria-hidden="true"
          />
        </li>
      </ul>

      <template v-for="(b, bi) in scene.texts" :key="`t${bi}`">
        <span
          v-for="(l, li) in b.lines"
          :key="li"
          class="flow-line absolute"
          :class="TEXT[b.role]"
          :style="{ left: left(l.x), top: `${l.y}px` }"
          :data-w="l.w.toFixed(2)"
          :aria-hidden="b.role === 'label' || b.role === 'sub' ? 'true' : undefined"
          >{{ l.text }}</span
        >
      </template>

      <template v-for="t in scene.tiles" :key="`e${t.id}`">
        <span v-if="t.etl" class="absolute flex gap-1 text-muted-foreground" :style="{ left: left(t.etl.x), top: `${t.etl.y}px` }">
          <span v-for="g in ETL_GLYPHS.filter((g) => t.etl!.stages.includes(g.stage))" :key="g.stage" :title="g.label" class="inline-flex"
            ><component :is="g.icon" class="size-3.5" aria-hidden="true" /><span class="sr-only">{{ g.label }}</span></span
          >
        </span>
      </template>
    </div>

    <div
      v-if="kinds.length || legend.length || caption"
      class="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 border-t pt-3 text-[11px] text-muted-foreground"
      data-test-id="flow-key"
    >
      <span v-for="k in kinds" :key="k" class="inline-flex items-center gap-1.5"
        ><svg viewBox="0 0 40 40" class="flow-key-shape size-3.5 overflow-visible" aria-hidden="true"><path :d="SHAPES[k].d" /></svg>{{ SHAPES[k].name }}</span
      >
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
}
/* Drawn exactly as measured: no kerning, no ligatures, no wrapping */
.flow-line {
  white-space: pre;
  font-kerning: none;
  font-variant-ligatures: none;
  font-feature-settings:
    "kern" 0,
    "liga" 0,
    "calt" 0;
}
.flow-via {
  color: color-mix(in oklab, var(--muted-foreground) 80%, transparent);
}
/* Shapes share one stroke and fill, so only the outline tells kinds apart */
.flow-node path,
.flow-key-shape path {
  fill: var(--card);
  stroke: color-mix(in oklab, var(--muted-foreground) 70%, transparent);
  stroke-width: 1.5;
  stroke-linejoin: round;
}
.flow-key-shape path {
  stroke-width: 3;
}
.flow-accent path {
  fill: color-mix(in oklab, var(--primary) 12%, var(--card));
  stroke: var(--primary);
  stroke-width: 2.5;
}
/* A system boundary, as in C4: dashed, never a step's outline */
.flow-band {
  border: 1.5px dashed color-mix(in oklab, var(--muted-foreground) 45%, transparent);
}
.flow-stroke {
  background: var(--flow-line);
}
/* A chevron whose tip is the head's point */
.flow-head::before {
  content: "";
  position: absolute;
  inset: 0;
  border-right: 2px solid var(--flow-line);
  border-bottom: 2px solid var(--flow-line);
}
.flow-head-right::before {
  transform: translate(-1px, 0) rotate(-45deg);
}
.flow-head-down::before {
  transform: translate(0, -1px) rotate(45deg);
}
</style>
