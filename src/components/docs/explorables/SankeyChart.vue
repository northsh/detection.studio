<script setup lang="ts">
/** A Sankey diagram. Point at a band or a block, or tap it, to read its count. */
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { NODE_WIDTH, layoutSankey, type SankeyLink, type SankeyNode } from "@/lib/explorables/sankey";

const props = defineProps<{ nodes: SankeyNode[]; links: SankeyLink[]; label: string; unit: string }>();
const frame = ref<HTMLElement>();
const room = ref(860);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(([entry]) => (room.value = entry.contentRect.width));
  observer.observe(frame.value!);
});
onBeforeUnmount(() => observer?.disconnect());
const narrow = computed(() => room.value < 600);
const layout = computed(() =>
  layoutSankey(
    props.nodes,
    props.links,
    narrow.value ? { width: Math.max(room.value, 280), height: 420, labels: 84 } : { width: 860, height: 380, labels: 170 },
  ),
);
const nf = (n: number) => n.toLocaleString("en-GB");

const picked = ref("");
watch(
  () => props.links,
  () => (picked.value = ""),
);
const key = (r: { from: { id: string }; to: { id: string } }) => `${r.from.id}>${r.to.id}`;
const lit = (r: (typeof layout.value.ribbons)[number]) => !picked.value || picked.value === key(r) || picked.value === r.from.id || picked.value === r.to.id;
const TONES = {
  sigma: "var(--sk-sigma)",
  labs: "var(--sk-labs)",
  both: "var(--sk-both)",
  fixed: "var(--sk-fixed)",
  plain: "var(--sk-plain)",
  quiet: "var(--sk-quiet)",
};
/** A band takes the colour of the more telling end */
const colour = (r: (typeof layout.value.ribbons)[number]) => TONES[r.to.tone === "plain" ? r.from.tone : r.to.tone];

const reading = computed(() => {
  const ribbon = layout.value.ribbons.find((r) => key(r) === picked.value);
  if (ribbon) return `${ribbon.from.name} to ${ribbon.to.name}: ${nf(ribbon.value)} ${props.unit}, ${Math.round((ribbon.value / ribbon.from.value) * 100)}%`;
  const box = layout.value.boxes.find((b) => b.id === picked.value);
  return box ? `${box.name}: ${nf(box.value)} ${props.unit}` : "";
});
</script>

<template>
  <div class="sankey">
    <div ref="frame" class="mx-4 mt-4">
      <svg :viewBox="`0 -4 ${layout.width} ${layout.height + 8}`" class="w-full" :class="{ narrow }" role="img" :aria-label="label" @pointerleave="picked = ''">
        <path
          v-for="r in layout.ribbons"
          :key="key(r)"
          :d="r.path"
          :fill="colour(r)"
          :style="{ opacity: lit(r) ? (picked ? 0.6 : 0.35) : 0.08 }"
          class="cursor-pointer transition-opacity duration-150"
          @pointerenter="picked = key(r)"
          @click="picked = key(r)"
        />
        <g v-for="b in layout.boxes" :key="b.id" class="cursor-pointer" @pointerenter="picked = b.id" @click="picked = b.id">
          <rect :x="b.x" :y="b.y" :width="NODE_WIDTH" :height="b.height" rx="2" :fill="TONES[b.tone]" />
          <text :x="b.x + NODE_WIDTH + (narrow ? 4 : 7)" :y="b.y + Math.max(b.height / 2, 12) - 2" class="sankey-name">
            {{ narrow ? (b.short ?? b.name) : b.name }}
          </text>
          <text :x="b.x + NODE_WIDTH + (narrow ? 4 : 7)" :y="b.y + Math.max(b.height / 2, 12) + 13" class="sankey-count">
            {{ nf(b.value) }}{{ narrow ? "" : ` ${unit}` }}
          </text>
        </g>
      </svg>
    </div>
    <p class="h-9 px-4 pt-2 text-xs text-muted-foreground tabular-nums" aria-live="polite">{{ reading }}</p>
  </div>
</template>

<style scoped>
.sankey {
  --sk-sigma: oklch(0.6 0.13 235);
  --sk-labs: oklch(0.62 0.19 355);
  --sk-both: oklch(0.56 0.18 290);
  --sk-fixed: oklch(0.68 0.14 65);
  --sk-plain: color-mix(in oklab, var(--foreground) 42%, var(--card));
  --sk-quiet: color-mix(in oklab, var(--foreground) 20%, var(--card));
}
.sankey text {
  paint-order: stroke;
  stroke: var(--card);
  stroke-width: 4px;
  stroke-linejoin: round;
}
.sankey-name {
  fill: var(--foreground);
  font-size: 13px;
  font-weight: 500;
}
.sankey-count {
  fill: var(--muted-foreground);
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}
.narrow .sankey-name,
.narrow .sankey-count {
  font-size: 11px;
}
</style>
