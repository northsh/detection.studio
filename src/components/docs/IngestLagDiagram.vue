<script setup lang="ts">
/**
 * Why a scheduled Splunk search over _time misses late events, and how an
 * _indextime window catches them. Two events, three runs every 15 minutes.
 * The geometry is a scene (src/lib/explorables/ingestLag.ts) whose text is
 * checked for clipping and overlap in its tests.
 */
import { computed, ref } from "vue";
import { clock, ingestLagScene, type Layout, type Mode } from "@/lib/explorables/ingestLag";

const mode = ref<Mode>("time");
const scenes = computed(() => (["phone", "wide"] as Layout[]).map((layout) => ({ layout, scene: ingestLagScene(mode.value, layout) })));
const outcome = computed(() => scenes.value[0].scene.events);
const TEXT_CLASS: Record<string, string> = { event: "fill-current", note: "fill-muted-foreground" };
</script>

<template>
  <figure class="not-prose my-6 rounded-xl border bg-card overflow-hidden" data-test-id="ingest-lag">
    <div class="flex flex-wrap items-center gap-2 border-b px-3 py-2">
      <span class="text-sm font-medium">Search window, every 15 minutes</span>
      <div class="ml-auto flex items-center gap-0.5 rounded-md bg-muted p-0.5 text-xs font-medium" role="tablist">
        <button
          v-for="m in ['time', 'index'] as const"
          :key="m"
          type="button"
          role="tab"
          :aria-selected="mode === m"
          class="rounded px-2 py-0.5 font-mono transition-colors"
          :class="mode === m ? 'bg-background text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'"
          @click="mode = m"
        >
          {{ m === "time" ? "earliest=-15m" : "_index_earliest=-15m" }}
        </button>
      </div>
    </div>

    <!-- The same timeline twice: on a phone it is turned on its side so the labels stay readable -->
    <svg
      v-for="{ layout, scene } in scenes"
      :key="layout"
      :viewBox="`0 0 ${scene.width} ${scene.height}`"
      class="h-auto w-full text-foreground [font-kerning:none]"
      :class="layout === 'phone' ? 'sm:hidden' : 'max-sm:hidden'"
      role="img"
      aria-label="Timeline of two events and three scheduled searches"
    >
      <line v-for="(g, i) in scene.guides" :key="`g${i}`" v-bind="g" stroke="currentColor" stroke-opacity="0.15" />
      <!-- Search windows on the timestamp the search filters by -->
      <rect
        v-for="(w, i) in scene.windows"
        :key="`w${i}`"
        :x="w.x"
        :y="w.y"
        :width="w.w"
        :height="w.h"
        rx="6"
        class="fill-primary/10 stroke-primary/30 transition-all duration-500"
      />
      <line v-for="(r, i) in scene.runRules" :key="`r${i}`" v-bind="r" stroke="currentColor" stroke-opacity="0.18" stroke-dasharray="2 4" />
      <g v-for="e in scene.events" :key="e.id">
        <path :d="e.curve" fill="none" stroke="currentColor" stroke-opacity="0.35" stroke-dasharray="3 3" />
        <circle
          v-for="p in [e.from, e.to]"
          :key="`${p.x},${p.y}`"
          :cx="p.x"
          :cy="p.y"
          r="6"
          :class="e.run ? 'fill-emerald-500' : 'fill-red-500'"
          class="transition-colors duration-500"
        />
      </g>
      <text
        v-for="(t, i) in scene.texts"
        :key="`t${i}`"
        :x="t.x"
        :y="t.y"
        :text-anchor="t.anchor"
        :font-size="t.size"
        :font-weight="t.weight"
        :font-family="t.mono ? 'ui-monospace, monospace' : undefined"
        :class="TEXT_CLASS[t.role] ?? 'fill-muted-foreground'"
      >
        {{ t.text }}
      </text>
    </svg>

    <figcaption class="grid gap-1 border-t px-3 py-2 text-xs sm:grid-cols-2">
      <span v-for="e in outcome" :key="e.id" class="flex items-center gap-1.5">
        <span class="size-2 rounded-full" :class="e.run ? 'bg-emerald-500' : 'bg-red-500'"></span>
        <span class="font-medium">{{ e.id }}</span>
        <span class="text-muted-foreground">
          {{ e.run ? `caught by the ${clock(e.run)} run` : "never searched: indexed after its _time window closed" }}
        </span>
      </span>
    </figcaption>
  </figure>
</template>
