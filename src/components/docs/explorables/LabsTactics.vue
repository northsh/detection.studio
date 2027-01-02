<script setup lang="ts">
/** How many recorded tests there are for each tactic and platform. Each number opens that list in Labs. */
import figures from "virtual:labs-figures";
import Explorable from "./Explorable.vue";

const PLATFORMS = { windows: "Windows", linux: "Linux", macos: "macOS" } as const;
type Platform = keyof typeof PLATFORMS;
const ids = Object.keys(PLATFORMS) as Platform[];
const top = Math.max(...figures.tactics.flatMap((t) => ids.map((p) => t.tests[p])));
const name = (id: string) => (id.charAt(0).toUpperCase() + id.slice(1)).replaceAll("-", " ");
/** The square root keeps the small numbers apart */
const shade = (n: number) => ({ background: `color-mix(in oklab, var(--primary) ${Math.round(Math.sqrt(n / top) * 45)}%, var(--card))` });
</script>

<template>
  <Explorable title="Recorded tests by tactic" test-id="labs-tactics">
    <div class="overflow-x-auto p-3">
      <table class="w-full border-separate border-spacing-1 text-sm">
        <thead>
          <tr class="text-xs text-muted-foreground">
            <th class="px-2 text-left font-medium">Tactic</th>
            <th v-for="p in ids" :key="p" class="w-[19%] font-medium">{{ PLATFORMS[p] }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="t in figures.tactics" :key="t.id">
            <th scope="row" class="px-2 text-left font-normal">{{ name(t.id) }}</th>
            <td v-for="p in ids" :key="p" class="p-0 text-center tabular-nums">
              <RouterLink
                v-if="t.tests[p]"
                :to="{ path: '/labs', query: { tactic: t.id, platform: p } }"
                class="block rounded-md py-1.5 text-foreground ring-primary hover:ring-2"
                :style="shade(t.tests[p])"
                :aria-label="`${name(t.id)} on ${PLATFORMS[p]}: ${t.tests[p]} tests`"
                >{{ t.tests[p] }}</RouterLink
              >
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </Explorable>
</template>
