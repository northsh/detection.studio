<script setup lang="ts">
/**
 * CIDR as bits: the prefix length says how many leading bits must match, and
 * everything after it is free. Sample addresses show where they leave the
 * network, next to what a string `startswith` would have decided.
 */
import { computed, ref, watch } from "vue";
import Explorable from "./Explorable.vue";
import ExSlider from "./ExSlider.vue";
import ExSegmented from "./ExSegmented.vue";
import { bits, firstMismatch, formatIp, inCidr, parseIp, range } from "@/lib/explorables/cidr";

const PRESETS = [
  { value: "10", base: "10.0.0.0", prefix: 8, naive: "10" },
  { value: "172", base: "172.16.0.0", prefix: 12, naive: "172." },
  { value: "192", base: "192.168.0.0", prefix: 16, naive: "192.168." },
  { value: "127", base: "127.0.0.0", prefix: 8, naive: "127." },
] as const;

const SAMPLES = [
  { ip: "10.20.30.40", note: "private" },
  { ip: "100.64.1.1", note: "carrier NAT" },
  { ip: "172.16.5.4", note: "private" },
  { ip: "172.31.255.1", note: "private" },
  { ip: "172.64.0.1", note: "public" },
  { ip: "192.168.1.10", note: "private" },
  { ip: "127.0.0.1", note: "loopback" },
  { ip: "203.0.113.7", note: "public" },
];

const props = withDefaults(defineProps<{ preset?: "10" | "172" | "192" | "127" }>(), { preset: "172" });
const preset = ref<string>(props.preset);
const baseText = ref("");
const prefix = ref(12);
const naive = ref("");

watch(
  preset,
  (p) => {
    const found = PRESETS.find((x) => x.value === p)!;
    baseText.value = found.base;
    prefix.value = found.prefix;
    naive.value = found.naive;
  },
  { immediate: true },
);

const base = computed(() => parseIp(baseText.value) ?? 0);
const r = computed(() => range(base.value, prefix.value));
const baseBits = computed(() => bits(base.value));
const cidr = computed(() => `${formatIp(r.value.first)}/${prefix.value}`);

const rows = computed(() =>
  SAMPLES.map((s) => {
    const n = parseIp(s.ip)!;
    const hit = inCidr(n, base.value, prefix.value);
    const str = s.ip.startsWith(naive.value);
    return { ...s, bits: bits(n), hit, str, miss: firstMismatch(n, base.value, prefix.value), disagree: hit !== str };
  }),
);
const disagreements = computed(() => rows.value.filter((x) => x.disagree).length);
const fmt = (n: number) => n.toLocaleString("en");
</script>

<template>
  <Explorable title="Addresses a CIDR range matches" test-id="cidr-explorer">
    <template #controls>
      <ExSegmented
        v-model="preset"
        label="range"
        mono
        :options="[
          { value: '10', label: '10/8' },
          { value: '172', label: '172.16/12' },
          { value: '192', label: '192.168/16' },
          { value: '127', label: '127/8' },
        ]"
      />
      <ExSlider v-model="prefix" label="prefix" :min="0" :max="32" :format="(v) => `/${v}`" />
    </template>

    <div class="space-y-5 px-4 py-5">
      <!-- The network: fixed bits, then free bits -->
      <div>
        <div class="mb-2 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs">
          <code class="font-mono text-sm font-semibold text-foreground">{{ cidr }}</code>
          <span class="text-muted-foreground">{{ formatIp(r.first) }} to {{ formatIp(r.last) }}</span>
          <span class="text-muted-foreground">{{ fmt(r.size) }} address{{ r.size === 1 ? "" : "es" }}</span>
        </div>
        <div class="flex gap-1.5">
          <div v-for="o in 4" :key="o" class="grid flex-1 grid-cols-8 gap-px">
            <div
              v-for="i in 8"
              :key="i"
              class="flex h-8 items-center justify-center font-mono text-xs transition-all duration-300 first:rounded-l-md last:rounded-r-md"
              :class="(o - 1) * 8 + i - 1 < prefix ? 'bg-primary/15 font-semibold text-primary' : 'bg-muted/60 text-muted-foreground/60'"
            >
              {{ (o - 1) * 8 + i - 1 < prefix ? baseBits[(o - 1) * 8 + i - 1] : "·" }}
            </div>
          </div>
        </div>
        <div class="mt-1.5 flex text-[11px] text-muted-foreground">
          <span class="transition-all duration-300" :style="{ width: `${(prefix / 32) * 100}%` }">
            <span v-if="prefix > 3" class="block truncate pr-1 text-primary">{{ prefix }} bits must match</span>
          </span>
          <span v-if="prefix < 30" class="truncate">{{ 32 - prefix }} bits can be anything</span>
        </div>
      </div>

      <!-- Sample addresses -->
      <div class="overflow-hidden rounded-xl border">
        <div
          class="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-x-3 border-b bg-muted/30 px-3 py-1.5 text-[11px] text-muted-foreground sm:grid-cols-[8.5rem_minmax(0,1fr)_auto_auto]"
        >
          <span>address</span>
          <span class="hidden sm:block">bits</span>
          <span class="text-center font-mono">cidr</span>
          <span class="text-center font-mono">startswith '{{ naive }}'</span>
        </div>
        <div
          v-for="row in rows"
          :key="row.ip"
          class="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-x-3 border-b px-3 py-1.5 text-xs transition-colors duration-300 last:border-b-0 sm:grid-cols-[8.5rem_minmax(0,1fr)_auto_auto]"
          :class="row.disagree ? 'bg-rose-500/5' : ''"
        >
          <span class="truncate">
            <span class="font-mono text-foreground">{{ row.ip }}</span>
            <span class="ml-1.5 text-[11px] text-muted-foreground">{{ row.note }}</span>
          </span>
          <span class="hidden gap-1 sm:flex">
            <span v-for="o in 4" :key="o" class="flex">
              <span
                v-for="i in 8"
                :key="i"
                class="w-[9px] text-center font-mono text-[10px] leading-5 transition-colors duration-300"
                :class="{
                  'text-emerald-600 dark:text-emerald-400': (o - 1) * 8 + i - 1 < prefix && (row.miss === -1 || (o - 1) * 8 + i - 1 < row.miss),
                  'rounded-sm bg-rose-500 font-bold text-white': (o - 1) * 8 + i - 1 === row.miss,
                  'text-muted-foreground/40': (o - 1) * 8 + i - 1 >= prefix || (row.miss !== -1 && (o - 1) * 8 + i - 1 > row.miss),
                }"
                >{{ row.bits[(o - 1) * 8 + i - 1] }}</span
              >
            </span>
          </span>
          <span
            class="w-14 rounded-md py-0.5 text-center text-[11px] font-medium transition-colors duration-300"
            :class="row.hit ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400' : 'bg-muted text-muted-foreground'"
            >{{ row.hit ? "match" : "no" }}</span
          >
          <span
            class="w-14 justify-self-center rounded-md py-0.5 text-center text-[11px] font-medium transition-colors duration-300"
            :class="
              row.disagree
                ? 'bg-rose-500/15 text-rose-700 dark:text-rose-400'
                : row.str
                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
                  : 'bg-muted text-muted-foreground'
            "
            >{{ row.str ? "match" : "no" }}</span
          >
        </div>
      </div>
    </div>

    <template #caption>
      <template v-if="disagreements">
        The string comparison gets {{ disagreements }} of {{ rows.length }} addresses wrong, shown in red. A prefix like
        <code class="font-mono text-foreground">'{{ naive }}'</code> compares characters, not bits, so it cannot express a boundary such as /12 that falls in
        the middle of an octet. In an exclusion, every wrong "match" is traffic your rule stops looking at.
      </template>
      <template v-else>
        For this range the string comparison happens to agree with <code class="font-mono text-foreground">cidr</code>, because the boundary falls on a whole
        octet. Move the prefix off a multiple of 8 and watch them drift apart.
      </template>
      The red bit in each row is the first place an address leaves the network.
    </template>
  </Explorable>
</template>
