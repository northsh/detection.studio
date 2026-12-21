<script setup lang="ts">
/**
 * Three correlation rules on the same failed-logon base rule, against three
 * attack shapes on top of a day's ordinary failures. Each bar is one group the
 * rule counts; the line is its threshold.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { BACKGROUND, RULES, SHAPES, catches, groups, type GroupBy } from "@/lib/explorables/spray";

const shape = ref("spray");
const by = ref<GroupBy>("ip");

const SHOWN = 6;
const attempts = computed(() => [...BACKGROUND, ...SHAPES.find((s) => s.id === shape.value)!.attempts]);
const rule = computed(() => RULES[by.value]);
const all = computed(() => groups(attempts.value, by.value));
const shown = computed(() => all.value.slice(0, SHOWN));
const hidden = computed(() => all.value.slice(SHOWN));
const scale = computed(() => Math.max(rule.value.threshold * 1.5, ...all.value.map((g) => g.count)));
const pct = (n: number) => `${(n / scale.value) * 100}%`;
const caught = computed(() => catches(attempts.value, by.value));
const others = computed(() => (["ip", "user", "none"] as GroupBy[]).filter((b) => b !== by.value && catches(attempts.value, b)));

const PHRASE: Record<GroupBy, string> = { ip: "grouping by IpAddress", user: "grouping by TargetUserName", none: "counting across the domain" };
const cap = (t: string) => t[0].toUpperCase() + t.slice(1);
const verdict = computed(() => {
  const own = cap(PHRASE[by.value]);
  if (caught.value) return `${own} raises an alert on it.`;
  if (!others.value.length) return `${own} misses it.`;
  return `${own} misses it, and ${others.value.map((o) => PHRASE[o]).join(" or ")} would catch it.`;
});
const SHAPE_TEXT: Record<string, string> = {
  spray: "one address tries one password against 16 accounts",
  brute: "one address tries 14 passwords against alice",
  distributed: "24 addresses each try one account, as in Microsoft's STRONTIUM and Storm-0940 reports",
};
</script>

<template>
  <Explorable title="Attack shapes and group-by" test-id="spray-explorer">
    <template #controls>
      <ExSegmented v-model="shape" label="attack" :options="SHAPES.map((s) => ({ value: s.id, label: s.label }))" />
      <ExSegmented
        v-model="by"
        label="group-by"
        mono
        :options="[
          { value: 'ip', label: 'IpAddress' },
          { value: 'user', label: 'TargetUserName' },
          { value: 'none', label: 'none' },
        ]"
      />
    </template>

    <div class="space-y-1.5 px-4 py-4 text-xs">
      <p class="mb-3 text-muted-foreground">
        <span class="font-mono text-foreground">{{ rule.type }}</span> of {{ rule.counts }}, fires at {{ rule.threshold }}
      </p>
      <div v-for="g in shown" :key="g.key" class="grid grid-cols-[minmax(0,9rem)_1fr_2.5rem] items-center gap-3" data-test-id="spray-group">
        <span class="truncate font-mono" :class="g.attacker ? 'text-foreground' : 'text-muted-foreground'" :title="g.key">{{ g.key }}</span>
        <div class="relative h-4 rounded-sm bg-muted">
          <div
            class="h-full rounded-sm transition-[width,background-color] duration-300 ease-out"
            :class="g.fires ? 'bg-rose-500/80' : g.attacker ? 'bg-foreground/40' : 'bg-foreground/15'"
            :style="{ width: pct(g.count) }"
          ></div>
          <div
            class="absolute inset-y-[-3px] w-px bg-foreground/70 transition-[left] duration-300 ease-out"
            :style="{ left: pct(rule.threshold) }"
            aria-hidden="true"
          ></div>
        </div>
        <span class="text-right tabular-nums" :class="g.fires ? 'font-semibold text-rose-600 dark:text-rose-400' : ''">{{ g.count }}</span>
      </div>
      <p v-if="hidden.length" class="pt-1 text-muted-foreground">
        and {{ hidden.length }} more {{ by === "ip" ? "addresses" : "accounts" }} at {{ hidden[0].count
        }}{{ hidden[0].count === hidden.at(-1)!.count ? "" : ` or fewer` }}
      </p>
    </div>

    <template #caption>
      The attack: {{ SHAPE_TEXT[shape] }}. The background is six users failing once each behind the VPN gateway and carol mistyping her password four times.
      {{ verdict }}
    </template>
  </Explorable>
</template>
