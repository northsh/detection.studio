<script setup lang="ts">
/**
 * GrantedAccess as bits: toggle the rights a process asks for on LSASS and
 * compare the bit test with the page's regex and an exact-value rule.
 */
import { computed, ref, watch } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { ALL_ACCESS, PRESETS, RIGHTS, VM_READ, bitTest, exactTest, regexTest, rightsOf, toHex } from "@/lib/explorables/accessMask";

const preset = ref(PRESETS[0].label);
const mask = ref(PRESETS[0].mask);
watch(preset, (p) => (mask.value = PRESETS.find((x) => x.label === p)!.mask));

const hex = computed(() => toHex(mask.value));
const digits = computed(() => hex.value.slice(2).split(""));
const has = (bit: number) => mask.value === ALL_ACCESS || (mask.value & bit) !== 0;
function toggle(bit: number) {
  const base = mask.value === ALL_ACCESS ? RIGHTS.reduce((m, r) => m | r.bit, 0) : mask.value;
  mask.value = base ^ bit;
}

const truth = computed(() => bitTest(mask.value));
const tests = computed(() => [
  { label: "GrantedAccess|re: '…[13579bdf][0-9a-f]$'", hit: regexTest(hex.value) },
  { label: "GrantedAccess: '0x1010'", hit: exactTest(hex.value, "0x1010") },
]);
const wrong = computed(() => tests.value.filter((t) => t.hit !== truth.value).length);
</script>

<template>
  <Explorable title="Which masks include VM_READ" test-id="access-mask-explorer">
    <template #controls>
      <ExSegmented v-model="preset" label="mask" mono :options="PRESETS.map((p) => ({ value: p.label, label: p.label }))" />
    </template>

    <div class="space-y-5 px-4 py-5">
      <div class="flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <code class="font-mono text-2xl font-semibold tracking-tight"
          >0x<span v-for="(d, i) in digits" :key="i" :class="i === digits.length - 2 ? 'text-primary underline decoration-2 underline-offset-4' : ''">{{
            d
          }}</span></code
        >
        <span class="text-xs text-muted-foreground">{{ rightsOf(mask).join(", ") || "no rights" }}</span>
      </div>

      <div class="flex flex-wrap gap-1.5">
        <button
          v-for="r in RIGHTS"
          :key="r.name"
          type="button"
          :aria-pressed="has(r.bit)"
          class="rounded-md border px-2 py-1 font-mono text-[11px] transition-colors"
          :class="has(r.bit) ? 'border-foreground/30 bg-foreground/5 text-foreground' : 'text-muted-foreground hover:text-foreground'"
          @click="toggle(r.bit)"
        >
          <span :class="r.bit === VM_READ ? 'font-semibold' : ''">{{ r.name }}</span>
          <span class="ml-1 text-muted-foreground">{{ toHex(r.bit) }}</span>
        </button>
      </div>

      <table class="w-full text-xs">
        <tbody>
          <tr class="border-b">
            <td class="py-1.5 pr-3 font-mono">mask &amp; 0x10</td>
            <td class="py-1.5 text-right font-medium">{{ truth ? "can read memory" : "can't read memory" }}</td>
          </tr>
          <tr v-for="t in tests" :key="t.label" class="border-b last:border-b-0">
            <td class="py-1.5 pr-3 font-mono">{{ t.label }}</td>
            <td class="py-1.5 text-right" :class="t.hit !== truth ? 'font-semibold text-rose-600 dark:text-rose-400' : 'text-muted-foreground'">
              {{ t.hit ? "match" : "no match" }}{{ t.hit !== truth ? (t.hit ? ", false alert" : ", missed") : "" }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <template #caption>
      The underlined digit holds bits 0x10 to 0x80, and it is odd whenever 0x10 is set, which is what the regex tests.
      <template v-if="wrong"> The exact-value rule is wrong here, because a tool that adds or drops one unrelated right changes the whole number.</template>
      <template v-else> Toggle a right other than VM_READ and watch the exact-value rule stop matching.</template>
    </template>
  </Explorable>
</template>
