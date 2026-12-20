<script setup lang="ts">
/**
 * A path diagram. layoutFlow() places every tile, line of text and stroke; this
 * component only draws the scenes, one per range of widths, and container queries
 * show the scene for the figure's width. Nothing here measures or wraps text, so
 * what the tests check is what the page shows.
 *
 * In markdown: <Flow title="..." :steps="[{ label: 'rules/', kind: 'file', sub: 'Sigma YAML' }, { label: 'sigma convert', kind: 'process', via: 'CI' }]" />
 * - `kind` picks the box's hue and icon (shapes.ts); no two kinds look alike, and the key lists those used.
 * - `icon` adds a badge, usually a brand logo, to the box's corner.
 * - `via` labels the arrow into a step.
 * - `group` puts consecutive steps with the same value in one shaded boundary.
 * - `branches` fans a step out into separate destinations, or in from separate sources.
 * - `mode` (push, pull or both) and `caption` add a note; `etl` marks a step's stages.
 */
import { computed, inject } from "vue";
import { ETL_GLYPHS, ICONS, KIND_ICONS, type DiagramIcon, type IconResolver } from "./icons";
import { layoutFlow, MAX_WIDTH, RAIL_WIDTHS } from "./layout";
import { KINDS, SHAPES, TONES, type Tone } from "./shapes";
import type { FlowStep, NodeKind, TextRole, Tile, X } from "./types";

const props = defineProps<{ steps: FlowStep[]; caption?: string; title?: string; mode?: "push" | "pull" | "both" }>();

const MODE = { push: "Push: the source sends", pull: "Pull: a collector polls", both: "Push and pull" };

const resolve = inject(ICONS, (() => undefined) as IconResolver);
/** A step's own icon, drawn as a badge on its box: a brand logo where the step names a product */
const badgeOf = (t: Tile): DiagramIcon | undefined => (t.icon ? resolve(t.icon) : undefined);
const hue = (tone: Tone) => ({ "--flow-h": TONES[tone].hue });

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
  <figure class="@container not-prose my-6 rounded-2xl border border-border/70 bg-card p-4 shadow-xs sm:p-5" data-test-id="docs-flow">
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
        class="flow-stroke absolute rounded-full"
        aria-hidden="true"
        :style="
          g.y1 === g.y2
            ? { left: left(g.x1), width: span(g.x1, g.x2), top: `${g.y1 - 1}px`, height: '2px' }
            : { left: left(g.x1, -1), width: '2px', top: `${Math.min(g.y1, g.y2)}px`, height: `${Math.abs(g.y2 - g.y1)}px` }
        "
      />
      <svg
        v-for="(h, hi) in scene.heads"
        :key="`h${hi}`"
        class="flow-head absolute size-2 overflow-visible"
        viewBox="0 0 8 8"
        aria-hidden="true"
        :style="h.dir === 'right' ? { left: left(h.x, -8), top: `${h.y - 4}px` } : { left: left(h.x, -4), top: `${h.y - 8}px` }"
      >
        <path :d="h.dir === 'right' ? 'M2 1L7 4L2 7' : 'M1 2L4 7L7 2'" />
      </svg>

      <ul class="contents" :aria-label="title">
        <li
          v-for="t in scene.tiles"
          :key="t.id"
          class="flow-node absolute size-10 rounded-xl"
          :class="{ 'flow-accent': t.accent }"
          :style="{ left: left(t.cx, -20), top: `${t.top}px`, ...(t.kind ? hue(SHAPES[t.kind].tone) : {}) }"
          :data-kind="t.kind"
          :aria-label="[shapeOf(t.kind)?.name, t.step.label, t.step.sub].filter(Boolean).join(', ')"
        >
          <component
            :is="KIND_ICONS[t.kind]"
            v-if="t.kind"
            class="flow-glyph absolute size-[18px]"
            :class="badgeOf(t) ? 'left-[7px] top-[7px]' : 'left-[11px] top-[11px]'"
            aria-hidden="true"
          />
          <span v-if="badgeOf(t)" class="flow-badge absolute right-[3px] bottom-[3px] grid size-4 place-items-center rounded-[5px]"
            ><component :is="badgeOf(t)!.icon" class="size-3" :class="badgeOf(t)!.logo ? '' : 'text-muted-foreground'" aria-hidden="true"
          /></span>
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
      class="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-border/60 pt-3 text-[11px] text-muted-foreground"
      data-test-id="flow-key"
    >
      <span v-for="k in kinds" :key="k" class="inline-flex items-center gap-1.5" :style="hue(SHAPES[k].tone)"
        ><span class="flow-node flow-key-box grid size-4 place-items-center rounded-[5px]"
          ><component :is="KIND_ICONS[k]" class="flow-glyph size-3" aria-hidden="true" /></span
        >{{ SHAPES[k].name }}</span
      >
      <span v-for="g in legend" :key="g.stage" class="inline-flex items-center gap-1"
        ><component :is="g.icon" class="size-3.5" aria-hidden="true" />{{ g.label.split(":")[0] }}</span
      >
      <span v-if="caption" class="basis-full text-xs">{{ caption }}</span>
    </div>
  </figure>
</template>

<style scoped>
/*
 * Colour, after Refactoring UI: one hue per tone, a light tint for the fill, a
 * stronger shade of the same hue for the outline and the icon, greys tinted
 * toward the site's violet, and a shadow rather than a border to lift the step
 * the figure is about.
 */
figure {
  --flow-line: color-mix(in oklab, var(--muted-foreground) 45%, transparent);
  --flow-fill-l: 0.96;
  --flow-fill-c: 0.04;
  --flow-stroke-l: 0.64;
  --flow-glyph-l: 0.5;
  --flow-shine: 0.7;
}
:where(.dark) figure {
  --flow-line: color-mix(in oklab, var(--muted-foreground) 55%, transparent);
  --flow-fill-l: 0.3;
  --flow-fill-c: 0.06;
  --flow-stroke-l: 0.68;
  --flow-glyph-l: 0.82;
  --flow-shine: 0.06;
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
  color: var(--muted-foreground);
}
/* A box shaded top to bottom, with a hairline in the tone's hue and a soft drop shadow */
.flow-node {
  background: linear-gradient(
    to bottom,
    oklch(calc(var(--flow-fill-l) + 0.02) calc(var(--flow-fill-c) * 0.6) var(--flow-h)),
    oklch(calc(var(--flow-fill-l) - 0.035) var(--flow-fill-c) var(--flow-h))
  );
  box-shadow:
    inset 0 0 0 1px oklch(var(--flow-stroke-l) 0.1 var(--flow-h) / 0.45),
    inset 0 1px 0 oklch(1 0 0 / var(--flow-shine)),
    0 1px 2px oklch(0.2 0.03 var(--flow-h) / 0.12),
    0 2px 6px -1px oklch(0.2 0.03 var(--flow-h) / 0.1);
}
.flow-key-box {
  box-shadow: inset 0 0 0 1px oklch(var(--flow-stroke-l) 0.1 var(--flow-h) / 0.45);
}
.flow-glyph {
  color: oklch(var(--flow-glyph-l) 0.14 var(--flow-h));
}
.flow-badge {
  background: var(--card);
  box-shadow:
    0 0 0 1px color-mix(in oklab, var(--border) 80%, transparent),
    0 1px 2px oklch(0 0 0 / 0.12);
}
/* The step the figure is about: the site's primary, lifted with a stronger shadow */
.flow-accent {
  background: linear-gradient(to bottom, color-mix(in oklab, var(--primary) 12%, var(--card)), color-mix(in oklab, var(--primary) 24%, var(--card)));
  box-shadow:
    inset 0 0 0 1.5px var(--primary),
    inset 0 1px 0 oklch(1 0 0 / var(--flow-shine)),
    0 4px 12px -2px color-mix(in oklab, var(--primary) 40%, transparent);
}
.flow-accent .flow-glyph {
  color: var(--primary);
}
/* A system boundary: a quiet panel behind its steps, no outline to mistake for a step */
.flow-band {
  background: color-mix(in oklab, var(--muted) 75%, transparent);
}
.flow-stroke {
  background: var(--flow-line);
}
/* A rounded chevron whose tip is the head's point */
.flow-head path {
  fill: none;
  stroke: var(--flow-line);
  stroke-width: 2;
  stroke-linecap: round;
  stroke-linejoin: round;
}
/*
 * Theme trials (2026-12-20). Each sets the same parts: box, ring, icon, lines, band.
 * The default above is "tinted".
 */
/* ink: neutral card boxes, a crisp hairline, ink icons; colour only on the accent and logos */
figure[data-flow-theme="ink"] .flow-node,
figure[data-flow-theme="tone"] .flow-node {
  background: var(--card);
  box-shadow:
    0 0 0 1px var(--border),
    0 1px 2px oklch(0 0 0 / 0.06);
}
figure[data-flow-theme="ink"] .flow-glyph {
  color: color-mix(in oklab, var(--foreground) 75%, transparent);
}
figure[data-flow-theme="ink"] .flow-key-box,
figure[data-flow-theme="tone"] .flow-key-box {
  box-shadow: 0 0 0 1px var(--border);
}
/* tone: as ink, with the tone's hue on the icon only */
figure[data-flow-theme="tone"] .flow-glyph {
  color: oklch(var(--flow-glyph-l) 0.15 var(--flow-h));
}
/* mono: one hue, the site's primary, at a few strengths */
figure[data-flow-theme="mono"] {
  --flow-line: color-mix(in oklab, var(--primary) 45%, transparent);
}
figure[data-flow-theme="mono"] .flow-node {
  background: color-mix(in oklab, var(--primary) 7%, var(--card));
  box-shadow: 0 0 0 1px color-mix(in oklab, var(--primary) 30%, transparent);
}
figure[data-flow-theme="mono"] .flow-key-box {
  box-shadow: 0 0 0 1px color-mix(in oklab, var(--primary) 30%, transparent);
}
figure[data-flow-theme="mono"] .flow-glyph {
  color: var(--primary);
}
figure[data-flow-theme="mono"] .flow-band {
  background: color-mix(in oklab, var(--primary) 5%, transparent);
}
/* solid: filled ink boxes with light icons */
figure[data-flow-theme="solid"] .flow-node {
  background: var(--foreground);
  box-shadow: 0 1px 2px oklch(0 0 0 / 0.15);
}
figure[data-flow-theme="solid"] .flow-glyph {
  color: var(--background);
}
figure[data-flow-theme="solid"] .flow-key-box {
  background: var(--foreground);
  box-shadow: none;
}
/* flat: drawn with a pen, a firm outline, no fill change and no shadow */
figure[data-flow-theme="flat"] {
  --flow-line: color-mix(in oklab, var(--foreground) 55%, transparent);
}
figure[data-flow-theme="flat"] .flow-node {
  background: var(--card);
  box-shadow: 0 0 0 1.5px color-mix(in oklab, var(--foreground) 70%, transparent);
  border-radius: 10px;
}
figure[data-flow-theme="flat"] .flow-key-box {
  box-shadow: 0 0 0 1.5px color-mix(in oklab, var(--foreground) 70%, transparent);
}
figure[data-flow-theme="flat"] .flow-glyph {
  color: var(--foreground);
}
figure[data-flow-theme="flat"] .flow-band {
  background: transparent;
  box-shadow: 0 0 0 1px color-mix(in oklab, var(--foreground) 18%, transparent);
}
/* soft: quiet grey boxes with no outline, as in Linear's diagrams */
figure[data-flow-theme="soft"] .flow-node,
figure[data-flow-theme="soft"] .flow-key-box {
  background: var(--muted);
  box-shadow: none;
}
figure[data-flow-theme="soft"] .flow-glyph {
  color: color-mix(in oklab, var(--foreground) 70%, transparent);
}
/* ring: card boxes outlined in the tone's hue, icon in the same hue */
figure[data-flow-theme="ring"] .flow-node,
figure[data-flow-theme="ring"] .flow-key-box {
  background: var(--card);
  box-shadow: 0 0 0 1.5px oklch(var(--flow-stroke-l) 0.12 var(--flow-h) / 0.8);
}
figure[data-flow-theme="ring"] .flow-glyph {
  color: oklch(var(--flow-glyph-l) 0.15 var(--flow-h));
}
/* The accent in every trial theme: solid primary with a light icon, no glow */
figure[data-flow-theme] .flow-accent {
  background: var(--primary);
  box-shadow: 0 1px 2px oklch(0 0 0 / 0.15);
}
figure[data-flow-theme] .flow-accent .flow-glyph {
  color: var(--primary-foreground);
}
figure[data-flow-theme="flat"] .flow-accent {
  box-shadow: 0 0 0 1.5px var(--primary);
}
</style>
