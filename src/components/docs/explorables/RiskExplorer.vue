<script setup lang="ts">
/**
 * Risk-based alerting on one host: each row is a behaviour rule and its risk
 * events over a day, the right column what the rule adds under the chosen
 * incident rule, and the bar the total against the threshold.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { HOSTS, THRESHOLD, contributions, firesAt, total, type Incident } from "@/lib/explorables/risk";

const hostId = ref("intrusion");
const mode = ref<Incident>("sum");

const host = computed(() => HOSTS.find((h) => h.id === hostId.value)!);
const rows = computed(() => contributions(host.value.events, mode.value));
const sum = computed(() => total(host.value.events, mode.value));
const threshold = computed(() => THRESHOLD[mode.value]);
const fired = computed(() => firesAt(host.value.events, mode.value));
const scale = computed(() => Math.max(threshold.value * 1.5, sum.value));
const pct = (n: number) => `${(n / scale.value) * 100}%`;
const at = (hour: number) => `${String(Math.floor(hour)).padStart(2, "0")}:${String(Math.round((hour % 1) * 60)).padStart(2, "0")}`;
const unit = computed(() => (mode.value === "distinct" ? "rules" : "points"));

const caption = computed(() => {
  const h = host.value;
  if (fired.value !== null) {
    const when = `The incident rule fires on ${h.host} at ${at(fired.value)}`;
    if (h.attack) return `${when}.`;
    const [r] = rows.value;
    return `${when}, on a build server doing its normal work: ${r.events.length} events from one rule add up to ${r.raw}.`;
  }
  if (mode.value === "distinct") {
    const high = h.events.find((e) => e.score > 60);
    const quiet = `${rows.value.length} distinct ${rows.value.length === 1 ? "rule is" : "rules are"} under ${threshold.value}, so the incident rule stays quiet.`;
    return high ? `${quiet} ${high.rule} scores ${high.score}, a high rule, so under the table above it raises a finding on its own.` : quiet;
  }
  const capped = rows.value.find((r) => r.counted < r.raw);
  return capped
    ? `The stacking limit counts ${capped.rule} for ${capped.counted}, three times its highest score, so the total stays under ${threshold.value}.`
    : `The total stays under ${threshold.value}.`;
});
</script>

<template>
  <Explorable title="Risk adding up on one host" test-id="risk-explorer">
    <template #controls>
      <ExSegmented v-model="hostId" label="host" :options="HOSTS.map((h) => ({ value: h.id, label: h.label }))" />
      <ExSegmented
        v-model="mode"
        label="incident rule"
        :options="[
          { value: 'sum', label: 'sum ≥ 100' },
          { value: 'capped', label: 'capped sum ≥ 100' },
          { value: 'distinct', label: '4 distinct rules' },
        ]"
      />
    </template>

    <div class="space-y-2 px-4 py-4 text-xs">
      <div class="grid grid-cols-[minmax(0,7rem)_1fr_3.5rem] sm:grid-cols-[minmax(0,10rem)_1fr_4.5rem] items-end gap-3 text-[11px] text-muted-foreground">
        <span class="font-mono">{{ host.host }}</span>
        <div class="flex justify-between font-mono tabular-nums"><span>00:00</span><span class="max-sm:hidden">12:00</span><span>24:00</span></div>
        <span class="text-right">counts</span>
      </div>
      <div
        v-for="r in rows"
        :key="r.rule"
        class="grid grid-cols-[minmax(0,7rem)_1fr_3.5rem] sm:grid-cols-[minmax(0,10rem)_1fr_4.5rem] items-center gap-3"
        data-test-id="risk-rule"
      >
        <span class="truncate" :title="r.rule">{{ r.rule }}</span>
        <div class="relative h-4 border-b border-dashed border-border">
          <span
            v-for="(e, i) in r.events"
            :key="i"
            class="absolute top-1/2 size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-foreground/60"
            :style="{ left: `${(e.hour / 24) * 100}%` }"
            :title="`${at(e.hour)}, score ${e.score}`"
          ></span>
        </div>
        <span class="text-right font-mono tabular-nums">
          <template v-if="mode === 'distinct'">1</template>
          <template v-else-if="r.counted < r.raw"
            ><s class="text-muted-foreground">{{ r.raw }}</s> {{ r.counted }}</template
          >
          <template v-else>{{ r.raw }}</template>
        </span>
      </div>
      <div class="grid grid-cols-[minmax(0,7rem)_1fr_3.5rem] sm:grid-cols-[minmax(0,10rem)_1fr_4.5rem] items-center gap-3 pt-2">
        <span class="font-medium">Total</span>
        <div class="relative h-4 rounded-sm bg-muted">
          <div
            class="h-full rounded-sm transition-[width,background-color] duration-300 ease-out"
            :class="fired !== null ? 'bg-rose-500/80' : 'bg-foreground/25'"
            :style="{ width: pct(sum) }"
          ></div>
          <div
            class="absolute inset-y-[-3px] w-px bg-foreground/70 transition-[left] duration-300 ease-out"
            :style="{ left: pct(threshold) }"
            aria-hidden="true"
          ></div>
        </div>
        <span class="text-right font-mono tabular-nums" :class="fired !== null ? 'font-semibold text-rose-600 dark:text-rose-400' : ''">
          {{ sum }} {{ unit === "rules" ? (sum === 1 ? "rule" : "rules") : "" }}
        </span>
      </div>
    </div>

    <template #caption>{{ caption }}</template>
  </Explorable>
</template>
