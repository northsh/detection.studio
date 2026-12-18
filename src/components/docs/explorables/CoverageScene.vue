<script setup lang="ts">
/**
 * One frame of the Prologue's coverage picture. The organisation's hosts and
 * services, the part the SIEM receives, the slices rules match, and an attack
 * path through them. `focus` decides what the frame brings forward.
 */
import { computed } from "vue";
import { Cloud, Database, Globe, Laptop, Printer, Server, Smartphone } from "lucide-vue-next";
import { DEVICES, EXCLUSION, LOGS, PATH, RULES, STORY, VIEW, WORLD, ZONE_LABELS, type Focus } from "@/lib/explorables/coverage";

const props = defineProps<{ focus: Focus }>();

const ICONS = { laptop: Laptop, server: Server, cloud: Cloud, phone: Smartphone, printer: Printer, database: Database, globe: Globe };
const at = (f: Focus) => STORY.findIndex((s) => s.focus === f);
const step = computed(() => at(props.focus));
const shown = (f: Focus) => step.value >= at(f);
const ruleOpacity = computed(() => (props.focus === "rules" ? 1 : shown("rules") ? 0.7 : 0));
const pathShown = computed(() => shown("path"));
const labelled = computed(() => step.value >= at("path"));
const zoned = computed(() => props.focus === "hide" || props.focus === "caught");

function deviceOpacity(logged: boolean) {
  if (props.focus === "world") return 0.9;
  return logged ? 0.75 : 0.25;
}
function stepOpacity(zone: string) {
  if (props.focus === "caught") return zone === "caught" ? 1 : 0.3;
  return 1;
}
const labelX = (s: (typeof PATH)[number]) => (s.anchor === "start" ? s.x - 10 : s.anchor === "end" ? s.x + 10 : s.x);
const linePoints = PATH.map((s) => `${s.x},${s.y}`).join(" ");
</script>

<template>
  <svg :viewBox="`0 0 ${VIEW.width} ${VIEW.height}`" class="block w-full" role="img" aria-hidden="true">
    <defs>
      <pattern id="coverage-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <line x1="0" y1="0" x2="0" y2="6" class="stroke-foreground/40" stroke-width="1.5" />
      </pattern>
    </defs>

    <rect v-bind="WORLD" class="fill-none stroke-border" stroke-width="1" />
    <text :x="WORLD.x + 14" :y="WORLD.y + 22" class="fill-muted-foreground text-[12px] max-sm:text-[20px]">Your organisation</text>

    <!-- The part the SIEM receives -->
    <g class="fade" :style="{ opacity: shown('logs') ? 1 : 0 }">
      <ellipse v-bind="LOGS" class="fill-foreground/[0.04] stroke-foreground/35" stroke-width="1.25" />
      <text :x="LOGS.cx" :y="LOGS.cy + LOGS.ry - 12" text-anchor="middle" class="fill-muted-foreground text-[12px] max-sm:text-[20px]">Events in your SIEM</text>
    </g>

    <!-- Hosts and services -->
    <component
      :is="ICONS[d.icon]"
      v-for="(d, i) in DEVICES"
      :key="i"
      :x="d.x - 9"
      :y="d.y - 9"
      :width="18"
      :height="18"
      :stroke-width="1.5"
      class="fade text-foreground"
      :style="{ opacity: deviceOpacity(d.logged) }"
    />

    <!-- Slices that rules match, with a filter inside one -->
    <g class="fade" :style="{ opacity: ruleOpacity }">
      <circle v-for="(c, i) in RULES" :key="i" v-bind="c" class="fill-none stroke-foreground/60" stroke-width="1.25" stroke-dasharray="1 0" />
      <circle v-bind="EXCLUSION" fill="url(#coverage-hatch)" class="stroke-foreground/45" stroke-width="1" stroke-dasharray="3 2" />
      <text :x="RULES[0].cx" :y="RULES[0].cy - RULES[0].r - 7" text-anchor="middle" class="fill-muted-foreground text-[12px] max-sm:text-[20px]">Sigma rule</text>
      <text :x="EXCLUSION.cx + EXCLUSION.r + 5" :y="EXCLUSION.cy - EXCLUSION.r + 2" class="fill-muted-foreground text-[11px] max-sm:text-[19px]">filter</text>
    </g>

    <!-- The attack path -->
    <g class="fade" :style="{ opacity: pathShown ? 1 : 0 }">
      <polyline :points="linePoints" fill="none" class="stroke-red-500/60" stroke-width="1.5" stroke-dasharray="5 4" />
      <g v-for="s in PATH" :key="s.label" class="fade" :style="{ opacity: stepOpacity(s.zone) }">
        <circle
          :cx="s.x"
          :cy="s.y"
          :r="s.zone === 'caught' && focus === 'caught' ? 8 : 5.5"
          :class="s.zone === 'caught' && focus === 'caught' ? 'fill-red-600 stroke-background' : 'fill-red-500 stroke-background'"
          stroke-width="2"
          class="grow"
        />
        <text
          class="fade"
          :style="{ opacity: labelled ? 1 : 0 }"
          :x="labelX(s)"
          :y="s.above ? s.y - 14 : s.y + 22"
          :text-anchor="s.anchor ?? 'middle'"
          :class="'fill-foreground text-[13px] font-medium max-sm:text-[24px]'"
        >
          {{ s.label }}
        </text>
        <text
          class="fade"
          :style="{ opacity: zoned ? 1 : 0 }"
          :x="labelX(s)"
          :y="s.above ? s.y - 30 : s.y + 37"
          :text-anchor="s.anchor ?? 'middle'"
          :class="'fill-muted-foreground text-[11px] max-sm:hidden'"
        >
          {{ ZONE_LABELS[s.zone] }}
        </text>
      </g>
    </g>
  </svg>
</template>

<style scoped>
.fade {
  transition: opacity 800ms ease;
}
.grow {
  transition: r 600ms ease, fill 600ms ease;
}
</style>
