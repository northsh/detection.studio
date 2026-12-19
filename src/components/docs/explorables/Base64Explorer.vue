<script setup lang="ts">
/**
 * Base64, bit by bit: characters become bytes, bytes become bits, bits are
 * regrouped in sixes, and each six becomes a character. Moving the value one
 * or two bytes along changes every group, and only the groups made entirely
 * of the value's own bits are safe to search for.
 */
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { fragments, layout, plainBase64 } from "@/lib/explorables/base64";

const props = withDefaults(defineProps<{ text?: string; offset?: number; wide?: boolean; offsets?: boolean }>(), {
  text: "http://",
  offset: 0,
  wide: false,
  offsets: true,
});

const text = ref(props.text);
const offset = ref(props.offset);
const encoding = ref<"utf8" | "utf16">(props.wide ? "utf16" : "utf8");
const wide = computed(() => encoding.value === "utf16");
const value = computed(() => text.value.slice(0, wide.value ? 6 : 10) || "h");
const l = computed(() => layout(value.value, offset.value, wide.value));
const frags = computed(() => fragments(value.value, wide.value));
const plain = computed(() => plainBase64(value.value, wide.value));

/** Hover: the bit columns to keep lit, or null for all */
const hover = ref<{ from: number; to: number } | null>(null);
const lit = (from: number, to: number) => !hover.value || (from < hover.value.to && to > hover.value.from);

/** px per bit: fill the width available, and scroll only when a bit would get too narrow to read */
const area = ref<HTMLElement | null>(null);
const width = ref(640);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(([entry]) => (width.value = entry.contentRect.width));
  if (area.value) observer.observe(area.value);
});
onBeforeUnmount(() => observer?.disconnect());
/**
 * Bits per row: everything on one row while a bit stays at least 9px wide,
 * otherwise wrap at whole 24-bit blocks (3 bytes, 4 Base64 characters), so
 * a phone shows one block per row instead of clipping the drawing.
 */
const MIN_CELL = 9;
const perRow = computed(() => {
  const total = l.value.bits.length;
  if (total * MIN_CELL <= width.value) return total;
  return Math.min(total, Math.max(24, Math.floor(width.value / (MIN_CELL * 24)) * 24));
});
const CELL = computed(() => Math.max(MIN_CELL, Math.min(16, Math.floor(width.value / perRow.value))));
const rows = computed(() => {
  const out: { from: number; to: number }[] = [];
  for (let from = 0; from < l.value.bits.length; from += perRow.value) out.push({ from, to: Math.min(from + perRow.value, l.value.bits.length) });
  return out;
});
/** A span of bit columns clipped to a row, as a CSS grid column, or null when it falls outside */
function col(row: { from: number; to: number }, from: number, to: number) {
  const a = Math.max(from, row.from);
  const b = Math.min(to, row.to);
  return b > a ? `${a - row.from + 1} / span ${b - a}` : null;
}
const hue = (owner: number) => (owner * 53 + 255) % 360;
const ownerColour = (owner: number, alpha = 1) =>
  owner < 0 ? `color-mix(in oklab, var(--muted-foreground) ${alpha * 35}%, transparent)` : `oklch(0.7 0.14 ${hue(owner)} / ${alpha})`;

/** A group's fill: one colour, or stripes of each owner when bits come from more than one byte */
function groupFill(owners: number[]) {
  if (owners.length === 1) return ownerColour(owners[0], 0.22);
  const stops = owners.map((o, i) => `${ownerColour(o, 0.28)} ${(i * 100) / owners.length}% ${((i + 1) * 100) / owners.length}%`);
  return `linear-gradient(90deg, ${stops.join(", ")})`;
}

/** Bit columns a character covers: a value character takes both of its UTF-16 bytes */
const span = (b: { owner: number }) => (wide.value && b.owner >= 0 ? 16 : 8);
const label = (ch: string) => (ch === "\u0000" ? "\\0" : ch === " " ? "␣" : ch);
const stableCount = computed(() => l.value.groups.filter((g) => g.stable).length);
const unstableCount = computed(() => l.value.groups.length - stableCount.value);
</script>

<template>
  <Explorable title="Base64, one bit at a time" test-id="base64-explorer">
    <template #controls>
      <label class="flex items-center gap-2 text-xs">
        <span class="text-muted-foreground">value</span>
        <input
          v-model="text"
          maxlength="10"
          spellcheck="false"
          class="w-24 rounded-md border bg-background px-2 py-0.5 font-mono text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring"
          aria-label="Value to encode"
        />
      </label>
      <ExSegmented
        v-model="offset"
        label="bytes before"
        :options="[
          { value: 0, label: '0' },
          { value: 1, label: '1' },
          { value: 2, label: '2' },
        ]"
      />
      <ExSegmented
        v-model="encoding"
        :options="[
          { value: 'utf8', label: 'UTF-8' },
          { value: 'utf16', label: 'UTF-16' },
        ]"
      />
    </template>

    <div v-for="(row, r) in rows" :key="row.from" class="flex" :class="{ 'border-t': r > 0 }">
      <!-- Row labels -->
      <div class="flex w-16 shrink-0 flex-col gap-1.5 border-r bg-muted/20 py-4 pl-3 pr-2 text-[11px] text-muted-foreground sm:w-20 sm:pl-4 sm:text-xs">
        <div class="flex h-7 items-center">characters</div>
        <div class="flex h-6 items-center">bytes</div>
        <div class="flex h-6 items-center">bits</div>
        <div class="flex h-6 items-center">sixes</div>
        <div class="flex h-9 items-center">Base64</div>
      </div>

      <!-- The drawing: scrolls inside the figure on narrow screens -->
      <div class="min-w-0 flex-1 overflow-x-auto px-4 py-4" @mouseleave="hover = null">
        <div v-if="r === 0" :ref="(el) => (area = el as HTMLElement | null)" class="w-full" aria-hidden="true"></div>
        <div class="grid gap-y-1.5" :style="{ gridTemplateColumns: `repeat(${row.to - row.from}, ${CELL}px)`, width: `${(row.to - row.from) * CELL}px` }">
          <!-- Characters: one per byte in UTF-8, one per two bytes in UTF-16 -->
          <template v-for="(b, i) in l.bytes" :key="`c${i}`">
            <div
              v-if="!(wide && b.owner >= 0 && b.char === '\u0000') && col(row, i * 8, i * 8 + span(b))"
              class="flex h-7 items-center justify-center rounded-md font-mono text-sm transition-opacity duration-200"
              :class="[b.owner < 0 ? 'text-muted-foreground/60' : 'font-semibold text-foreground', lit(i * 8, i * 8 + span(b)) ? 'opacity-100' : 'opacity-25']"
              :style="{ gridColumn: col(row, i * 8, i * 8 + span(b))!, gridRow: 1, background: b.owner >= 0 ? ownerColour(b.owner, 0.14) : undefined }"
              @mouseenter="hover = { from: i * 8, to: i * 8 + span(b) }"
            >
              {{ label(b.char) }}
            </div>
          </template>

          <!-- Bytes in hex -->
          <template v-for="(b, i) in l.bytes" :key="`b${i}`">
            <div
              v-if="col(row, i * 8, i * 8 + 8)"
              class="mx-px flex h-6 items-center justify-center rounded border font-mono text-[11px] tabular-nums transition-opacity duration-200"
              :class="[b.owner < 0 ? 'border-dashed text-muted-foreground/70' : 'text-foreground', lit(i * 8, i * 8 + 8) ? 'opacity-100' : 'opacity-25']"
              :style="{ gridColumn: col(row, i * 8, i * 8 + 8)!, gridRow: 2, borderColor: b.owner >= 0 ? ownerColour(b.owner, 0.6) : undefined }"
              @mouseenter="hover = { from: i * 8, to: i * 8 + 8 }"
            >
              0x{{ b.value.toString(16).padStart(2, "0") }}
            </div>
          </template>

          <!-- Bits -->
          <template v-for="(bit, i) in l.bits" :key="`t${i}`">
            <div
              v-if="i >= row.from && i < row.to"
              class="flex h-6 items-center justify-center font-mono text-[11px] transition-all duration-200"
              :class="[lit(i, i + 1) ? 'opacity-100' : 'opacity-20', bit.value ? 'font-bold text-foreground' : 'text-muted-foreground']"
              :style="{
                gridRow: 3,
                gridColumn: i - row.from + 1,
                background: ownerColour(bit.owner, bit.value ? 0.3 : 0.12),
                borderRadius: i % 8 === 0 ? '4px 0 0 4px' : i % 8 === 7 ? '0 4px 4px 0' : undefined,
              }"
              @mouseenter="hover = { from: i - (i % 6), to: i - (i % 6) + 6 }"
            >
              {{ bit.value }}
            </div>
          </template>

          <!-- Six-bit groups -->
          <template v-for="g in l.groups" :key="`g${g.start}`">
            <div
              v-if="g.start >= row.from && g.start < row.to"
              class="mx-px flex h-6 items-center justify-center rounded font-mono text-[11px] tabular-nums transition-opacity duration-200"
              :class="lit(g.start, g.start + 6) ? 'opacity-100' : 'opacity-25'"
              :style="{ gridRow: 4, gridColumn: `${g.start - row.from + 1} / span 6`, background: groupFill(g.owners) }"
              @mouseenter="hover = { from: g.start, to: g.start + 6 }"
            >
              {{ g.value }}
            </div>
          </template>

          <!-- Base64 characters -->
          <template v-for="g in l.groups" :key="`o${g.start}`">
            <div
              v-if="g.start >= row.from && g.start < row.to"
              class="mx-0.5 flex h-9 items-center justify-center rounded-lg font-mono text-base transition-all duration-300"
              :class="[
                g.stable ? 'bg-primary/12 font-semibold text-primary ring-1 ring-primary/30' : 'border border-dashed text-muted-foreground/60',
                lit(g.start, g.start + 6) ? 'opacity-100' : 'opacity-25',
              ]"
              :style="{ gridRow: 5, gridColumn: `${g.start - row.from + 1} / span 6` }"
              :title="g.stable ? 'Every bit comes from the value: safe to search for' : 'Shares bits with the neighbouring bytes: changes with the context'"
              @mouseenter="hover = { from: g.start, to: g.start + 6 }"
            >
              {{ g.char }}
            </div>
          </template>
        </div>
      </div>
    </div>

    <div v-if="offsets" class="grid gap-3 border-t bg-muted/20 px-4 py-3 text-xs sm:grid-cols-[auto_1fr]">
      <span class="pt-1 text-muted-foreground"><code class="font-mono">base64offset</code> searches for</span>
      <div class="flex flex-wrap gap-1.5">
        <button
          v-for="(f, i) in frags"
          :key="i"
          type="button"
          class="rounded-md px-2 py-1 font-mono transition-all duration-200"
          :class="i === offset ? 'bg-primary text-primary-foreground shadow-xs' : 'bg-background text-foreground ring-1 ring-border hover:ring-primary/40'"
          :aria-pressed="i === offset"
          @click="offset = i"
        >
          {{ f }}
        </button>
      </div>
      <span class="pt-1 text-muted-foreground"><code class="font-mono">base64</code> searches for</span>
      <div>
        <span class="rounded-md bg-background px-2 py-1 font-mono ring-1 ring-border">{{ plain }}</span>
      </div>
    </div>

    <template #caption>
      With {{ offset }} byte{{ offset === 1 ? "" : "s" }} in front, <code class="font-mono text-foreground">{{ value }}</code> starts {{ offset * 8 }} bits into
      a group of 24. {{ stableCount }} characters are built only from its own bits and look the same in any command line. The {{ unstableCount }} dashed ones
      share bits with the neighbouring bytes, so they change with the context and a search cannot rely on them. Hover any row to trace the bits through.
    </template>
  </Explorable>
</template>
