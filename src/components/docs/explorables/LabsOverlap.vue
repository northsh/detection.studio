<script setup lang="ts">
/** How Labs and SigmaHQ overlap: the attack tests, the rules, the tactics or the corrections. */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import SankeyChart from "./SankeyChart.vue";
import { FLOORS, OUTCOMES, fixKinds, openWork, ruleSets, tacticRows, testFunnel, type Floor, type TestSource } from "@/lib/explorables/labsOverlap";

const props = defineProps<{ view: "tests" | "rules" | "tactics" | "fixes" }>();
const TITLES = {
  tests: "Whose rules match each attack test?",
  rules: "Every rule in SigmaHQ and Labs",
  tactics: "Overlap by tactic",
  fixes: "Faults corrected in SigmaHQ rules",
};

const floor = ref<Floor>("any");
const source = ref<TestSource>("all");
const SOURCES = [
  { value: "all" as const, label: "All tests" },
  { value: "atomic" as const, label: "Atomic Red Team" },
  { value: "labs" as const, label: "Labs' own" },
];

const tests = computed(() => testFunnel(source.value, floor.value));
const rules = ruleSets();
const tactics = computed(() => tacticRows(floor.value));
const widest = computed(() => Math.max(...tactics.value.map((t) => t.sigmahq + t.both + t.labs)));
const mostFixed = Math.max(...fixKinds.map((k) => k.proven + k.unproven));
const nf = (n: number) => n.toLocaleString("en-GB");
</script>

<template>
  <Explorable :title="TITLES[view]" :test-id="`labs-overlap-${view}`">
    <template v-if="view === 'tests' || view === 'tactics'" #controls>
      <ExSegmented v-if="view === 'tests'" v-model="source" :options="SOURCES" />
      <ExSegmented v-model="floor" :options="FLOORS" />
    </template>

    <template v-if="view === 'tests' || view === 'rules'">
      <p class="max-w-prose px-4 pt-4 text-[0.9375rem] leading-relaxed text-pretty">
        <template v-if="view === 'tests'">
          Labs has recorded <strong>{{ nf(tests.recorded) }}</strong> attack tests. SigmaHQ's rules match
          <strong>{{ nf(tests.found.sigmahq + tests.found.both) }}</strong> of them, and Labs' rules match another <strong>{{ nf(tests.found.labs) }}</strong
          >. The chart also counts <strong>{{ nf(tests.waiting) }}</strong> tests that are still to be recorded.
        </template>
        <template v-else>
          SigmaHQ has <strong>{{ nf(rules.sides.sigmahq.total) }}</strong> rules and Labs has <strong>{{ nf(rules.sides.labs.total) }}</strong
          >. Labs has nothing like <strong>{{ nf(rules.sides.sigmahq.only) }}</strong> of SigmaHQ's, and SigmaHQ has nothing like
          <strong>{{ nf(rules.sides.labs.only) }}</strong> of Labs'. Labs' count includes <strong>{{ nf(openWork.rules) }}</strong> rules that aren't finished
          yet.
        </template>
      </p>
      <SankeyChart
        v-if="view === 'tests'"
        :nodes="tests.nodes"
        :links="tests.links"
        unit="tests"
        label="Attack tests by source, state and the rules that match"
      />
      <template v-else>
        <SankeyChart
          :nodes="rules.nodes"
          :links="rules.links"
          unit="rules"
          label="The rules of SigmaHQ and Labs, by whether the other has one like it, then by platform"
        />
        <dl class="grid gap-x-8 gap-y-5 border-t px-4 py-5 sm:grid-cols-3">
          <div v-for="o in OUTCOMES" :key="o.id" class="text-sm">
            <dt class="flex items-baseline gap-2 font-medium"><span class="size-2.5 shrink-0 rounded-sm" :class="`ov-${o.tone}`"></span>{{ o.name }}</dt>
            <dd class="mt-1">{{ o.meaning }}</dd>
            <dd class="mt-1 text-muted-foreground">Example: {{ o.example }}</dd>
          </div>
        </dl>
        <div class="overflow-x-auto border-t px-4 py-4">
          <table class="w-full text-xs tabular-nums sm:text-sm">
            <thead>
              <tr class="text-left text-muted-foreground">
                <th class="py-1.5 font-medium">Platform</th>
                <th class="py-1.5 px-1! text-right sm:px-3! font-medium">SigmaHQ</th>
                <th class="py-1.5 px-1! text-right sm:px-3! font-medium">Only there</th>
                <th class="py-1.5 px-1! text-right sm:px-3! font-medium">Labs</th>
                <th class="py-1.5 px-1! text-right sm:px-3! font-medium">Only there</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="p in rules.platforms" :key="p.name">
                <tr class="border-t font-medium">
                  <td class="py-1.5">{{ p.name }}</td>
                  <td class="py-1.5 px-1! text-right sm:px-3!">{{ nf(p.sigmahq.total) }}</td>
                  <td class="py-1.5 px-1! text-right sm:px-3!">{{ nf(p.sigmahq.only) }}</td>
                  <td class="py-1.5 px-1! text-right sm:px-3!">{{ nf(p.labs.total) }}</td>
                  <td class="py-1.5 px-1! text-right sm:px-3!">{{ nf(p.labs.only) }}</td>
                </tr>
                <tr v-for="q in p.products" :key="q.name" class="text-muted-foreground">
                  <td class="py-1 pl-5! sm:pl-8!">{{ q.name }}</td>
                  <td class="py-1 px-1! text-right sm:px-3!">{{ nf(q.sigmahq.total) }}</td>
                  <td class="py-1 px-1! text-right sm:px-3!">{{ nf(q.sigmahq.only) }}</td>
                  <td class="py-1 px-1! text-right sm:px-3!">{{ nf(q.labs.total) }}</td>
                  <td class="py-1 px-1! text-right sm:px-3!">{{ nf(q.labs.only) }}</td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </template>
    </template>

    <div v-else-if="view === 'tactics'" class="flex flex-col gap-2 px-4 py-4">
      <div
        v-for="t in tactics"
        :key="t.id"
        class="grid grid-cols-[minmax(0,1fr)_3rem] items-center gap-x-3 gap-y-1 text-sm sm:grid-cols-[11rem_minmax(0,1fr)_3rem]"
      >
        <span>{{ t.name }}</span>
        <span
          class="flex h-5 overflow-hidden rounded bg-muted max-sm:order-last max-sm:col-span-2"
          role="img"
          :aria-label="`SigmaHQ only ${t.sigmahq}, both ${t.both}, Labs only ${t.labs}`"
        >
          <span class="ov-sigma transition-[width] duration-300" :style="{ width: `${(t.sigmahq / widest) * 100}%` }"></span>
          <span class="ov-both transition-[width] duration-300" :style="{ width: `${(t.both / widest) * 100}%` }"></span>
          <span class="ov-labs transition-[width] duration-300" :style="{ width: `${(t.labs / widest) * 100}%` }"></span>
        </span>
        <span class="text-right font-medium tabular-nums">+{{ t.labs }}</span>
      </div>
    </div>

    <div v-else class="flex flex-col gap-2 px-4 py-4">
      <div
        v-for="k in fixKinds"
        :key="k.id"
        class="grid grid-cols-[minmax(0,1fr)_3rem] items-center gap-x-3 gap-y-1 text-sm sm:grid-cols-[14rem_minmax(0,1fr)_3rem]"
      >
        <span>{{ k.name }}</span>
        <span class="flex h-5 overflow-hidden rounded bg-muted max-sm:order-last max-sm:col-span-2" role="img" :aria-label="`${k.proven + k.unproven} rules`">
          <span class="ov-fixed" :style="{ width: `${((k.proven + k.unproven) / mostFixed) * 100}%` }"></span>
        </span>
        <span class="text-right font-medium tabular-nums">{{ k.proven + k.unproven }}</span>
      </div>
    </div>

    <template v-if="view === 'tactics'" #caption>
      <span class="inline-flex flex-wrap gap-x-5 gap-y-1">
        <span class="inline-flex items-center gap-1.5"><span class="ov-sigma size-2.5 rounded-sm"></span>SigmaHQ only</span>
        <span class="inline-flex items-center gap-1.5"><span class="ov-both size-2.5 rounded-sm"></span>SigmaHQ and Labs</span>
        <span class="inline-flex items-center gap-1.5"><span class="ov-labs size-2.5 rounded-sm"></span>Labs only, counted at the end</span>
      </span>
    </template>
  </Explorable>
</template>

<style scoped>
.ov-sigma {
  background: oklch(0.6 0.13 235);
}
.ov-labs {
  background: oklch(0.62 0.19 355);
}
.ov-fixed {
  background: oklch(0.68 0.14 65);
}
.ov-both {
  background: oklch(0.56 0.18 290);
}
</style>
