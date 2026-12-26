<script setup lang="ts">
/**
 * One frame of the Prologue's coverage picture: the organisation's sources,
 * the part the SIEM receives, the slices rules match, and an attack path
 * through them. `focus` decides what the frame brings forward, and `layout`
 * picks the wide (desktop) or tall (phone) geometry. Every text comes from
 * coverageScene, whose overlaps are checked in the tests.
 */
import { computed } from "vue";
import { AppWindow, Cloud, Laptop, Printer, Server, Smartphone } from "lucide-vue-next";
import { coverageScene, DEVICE_INFO, LAYOUTS, STEPS, STORY, type DeviceKind, type Focus } from "@/lib/explorables/coverage";

const props = defineProps<{ focus: Focus; layout: "wide" | "tall" }>();

const L = computed(() => LAYOUTS[props.layout]);
const ICONS: Record<DeviceKind, unknown> = { phones: Smartphone, printers: Printer, saas: AppWindow, laptops: Laptop, servers: Server, cloud: Cloud };
const kinds = Object.keys(DEVICE_INFO) as DeviceKind[];
const hatch = computed(() => `coverage-hatch-${props.layout}`);

const at = (f: Focus) => STORY.findIndex((s) => s.focus === f);
const step = computed(() => at(props.focus));
const shown = (f: Focus) => step.value >= at(f);
const zoned = computed(() => props.focus === "hide" || props.focus === "caught");

function deviceOpacity(kind: DeviceKind) {
  if (props.focus === "world") return 1;
  return DEVICE_INFO[kind].logged ? 0.9 : 0.45;
}
function stepOpacity(zone: string) {
  if (props.focus === "caught") return zone === "caught" ? 1 : 0.3;
  return 1;
}
/** The texts of the last step hold those of every step, so a text that fades out keeps its place */
const texts = computed(() => new Map(coverageScene(L.value, "caught").texts.map((t) => [t.key, t])));
const text = (key: string) => texts.value.get(key)!.text;
function label(key: string) {
  const t = texts.value.get(key)!;
  return { x: t.x, y: t.y, "font-size": t.size, "text-anchor": t.anchor };
}
const linePoints = computed(() => STEPS.map((s) => `${L.value.steps[s.id].x},${L.value.steps[s.id].y}`).join(" "));
</script>

<template>
  <svg :viewBox="`0 0 ${L.view.width} ${L.view.height}`" class="block w-full font-sans" role="img" aria-hidden="true">
    <defs>
      <pattern :id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <line x1="0" y1="0" x2="0" y2="6" class="stroke-foreground/45" stroke-width="1.5" />
      </pattern>
    </defs>

    <!-- The organisation -->
    <rect v-bind="L.world" class="fill-none stroke-border" stroke-width="1" />
    <text v-bind="label('world')" class="fill-muted-foreground font-medium">{{ text("world") }}</text>

    <!-- The part the SIEM receives -->
    <g class="fade" :style="{ opacity: shown('logs') ? 1 : 0 }">
      <ellipse
        v-bind="L.logs"
        class="fade-colors"
        :class="focus === 'logs' ? 'fill-foreground/[0.08] stroke-foreground/70' : 'fill-foreground/[0.05] stroke-foreground/35'"
        stroke-width="1.5"
      />
      <text v-bind="label('logs')" class="fill-foreground/80 font-medium">{{ text("logs") }}</text>
    </g>

    <!-- Sources, grouped by whether the SIEM receives them -->
    <g v-for="k in kinds" :key="k" class="fade" :style="{ opacity: deviceOpacity(k) }">
      <component :is="ICONS[k]" :x="L.devices[k].x - 10" :y="L.devices[k].y - 10" :width="20" :height="20" :stroke-width="1.5" class="text-foreground" />
      <text v-bind="label(`device-${k}`)" class="fill-muted-foreground">{{ text(`device-${k}`) }}</text>
    </g>

    <!-- Slices that rules match, with a filter inside one -->
    <g class="fade" :style="{ opacity: shown('rules') ? 1 : 0 }">
      <circle
        v-for="(c, i) in L.rules"
        :key="i"
        v-bind="c"
        class="fade-colors"
        :class="focus === 'rules' ? 'fill-foreground/[0.1] stroke-foreground/80' : 'fill-foreground/[0.06] stroke-foreground/50'"
        stroke-width="1.5"
      />
      <circle v-bind="L.exclusion" :fill="`url(#${hatch})`" class="stroke-foreground/50" stroke-width="1" stroke-dasharray="3 2" />
      <text v-bind="label('rules')" class="fill-foreground/80 font-medium">{{ text("rules") }}</text>
      <text v-bind="label('filter')" class="fill-muted-foreground">{{ text("filter") }}</text>
    </g>

    <!-- The attack path -->
    <g class="fade" :style="{ opacity: shown('path') ? 1 : 0 }">
      <polyline :points="linePoints" fill="none" class="stroke-red-500/60" stroke-width="1.5" stroke-dasharray="5 4" />
      <g v-for="s in STEPS" :key="s.id" class="fade" :style="{ opacity: stepOpacity(s.zone) }">
        <circle
          :cx="L.steps[s.id].x"
          :cy="L.steps[s.id].y"
          :r="s.zone === 'caught' && focus === 'caught' ? 8 : 5.5"
          class="grow fill-red-500 stroke-background"
          stroke-width="2"
        />
        <text
          v-bind="label(`step-${s.id}`)"
          class="fill-foreground font-semibold"
          paint-order="stroke"
          stroke-width="4"
          stroke-linejoin="round"
          style="stroke: var(--card)"
        >
          {{ text(`step-${s.id}`) }}
        </text>
        <text
          v-bind="label(`zone-${s.id}`)"
          class="fade fill-muted-foreground"
          :style="{ opacity: zoned ? 1 : 0, stroke: 'var(--card)' }"
          paint-order="stroke"
          stroke-width="4"
          stroke-linejoin="round"
        >
          {{ text(`zone-${s.id}`) }}
        </text>
      </g>
    </g>
  </svg>
</template>

<style scoped>
.fade {
  transition: opacity 800ms ease;
}
.fade-colors {
  transition:
    fill 600ms ease,
    stroke 600ms ease;
}
.grow {
  transition: r 600ms ease;
}
</style>
