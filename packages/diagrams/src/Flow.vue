<script setup lang="ts">
/**
 * A path diagram. layoutFlow() places every tile, line of text and stroke; this
 * component only draws the scenes, one per range of widths, and container queries
 * show the scene for the figure's width. Nothing here measures or wraps text, so
 * what the tests check is what the page shows.
 *
 * In markdown: <Flow title="..." :steps="[{ label: 'rules/', sub: 'Sigma YAML' }, { label: 'sigma convert', via: 'CI' }]" />
 * - `via` labels the arrow into a step.
 * - `group` puts consecutive steps with the same value in one band.
 * - `branches` fans a step out into separate destinations, or in from separate sources.
 * - `mode` (push, pull or both) and `caption` add a note; `etl` marks a step's stages.
 */
import { computed, inject } from "vue";
import { ETL_GLYPHS, ICONS, type IconResolver } from "./icons";
import { layoutFlow, MAX_WIDTH, RAIL_WIDTHS } from "./layout";
import type { FlowStep, TextRole, X } from "./types";

const props = defineProps<{ steps: FlowStep[]; caption?: string; title?: string; mode?: "push" | "pull" | "both" }>();

const MODE = { push: "Push: the source sends", pull: "Pull: a collector polls", both: "Push and pull" };

const resolve = inject(ICONS, (() => undefined) as IconResolver);
const icon = (key: string) => resolve(key) ?? resolve("pipeline");

const scenes = computed(() => layoutFlow(props.steps));

const legend = computed(() => {
  const used = new Set(props.steps.flatMap((s) => [...(s.etl ?? []), ...(s.branches ?? []).flatMap((b) => b.etl ?? [])]));
  return ETL_GLYPHS.filter((g) => used.has(g.stage));
});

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
        class="absolute rounded-2xl bg-muted/50 ring-1 ring-inset ring-border/70"
        :style="{ left: left(b.left), width: span(b.left, b.right), top: `${b.top}px`, height: `${b.bottom - b.top}px` }"
        data-test-id="flow-group"
      >
        <component :is="icon(b.icon)?.icon" class="absolute left-3 top-[9px] size-3.5 text-muted-foreground" aria-hidden="true" />
      </div>
      <div
        v-for="(c, ci) in scene.cells"
        :key="`c${ci}`"
        class="absolute rounded-xl bg-muted/40 ring-1 ring-inset ring-border/60"
        :style="{ left: left(c.left), width: span(c.left, c.right), top: `${c.top}px`, height: `${c.bottom - c.top}px` }"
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
          class="absolute inline-flex size-10 items-center justify-center rounded-xl ring-1 ring-inset"
          :class="[icon(t.icon)?.tint, t.accent ? 'shadow-[0_0_0_3px_var(--background),0_0_0_5px_var(--primary)]' : '']"
          :style="{ left: left(t.cx, -20), top: `${t.top}px` }"
          :aria-label="[t.step.label, t.step.sub].filter(Boolean).join(', ')"
        >
          <component :is="icon(t.icon)?.icon" class="size-5" aria-hidden="true" />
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
  color: color-mix(in oklab, var(--muted-foreground) 65%, transparent);
  font-style: italic;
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
