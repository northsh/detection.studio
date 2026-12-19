<script setup lang="ts">
/**
 * The Pyramid of Pain as a sequence of attacker moves: each cheap change
 * defeats the rules on one level, and only the behaviour rule survives.
 * Click a level to see what a Sigma rule at that level matches.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";

const LEVELS = [
  {
    name: "Hash values",
    pain: "Trivial",
    match: "Hashes|contains: 'SHA256=4F2A…'",
    move: "Rebuilds Mimikatz from source",
    cost: "minutes",
  },
  {
    name: "IP addresses",
    pain: "Easy",
    match: "DestinationIp: '203.0.113.7'",
    move: "Moves the server to a new VPS",
    cost: "minutes",
  },
  {
    name: "Domain names",
    pain: "Simple",
    match: "QueryName|endswith: '.example.net'",
    move: "Registers another domain",
    cost: "hours",
  },
  {
    name: "Network and host artifacts",
    pain: "Annoying",
    match: "CommandLine|contains: 'sekurlsa::logonpasswords'",
    move: "Runs it interactively, no arguments",
    cost: "hours",
  },
  {
    name: "Tools",
    pain: "Challenging",
    match: "OriginalFileName: 'mimikatz.exe'",
    move: "Switches to a custom dumper",
    cost: "days to weeks",
  },
  {
    name: "TTPs",
    pain: "Tough",
    match: "TargetImage|endswith: '\\lsass.exe'\nGrantedAccess: '0x1010'",
    move: "Must stop reading LSASS memory",
    cost: "gives up the technique",
  },
] as const;

/** How many levels the attacker has got past, from 0 to 5 */
const step = ref(0);
const selected = ref(0);

const H = 280;
const APEX = 12;
const HALF = 168;
const BAND = (H - APEX) / LEVELS.length;
const half = (y: number) => (HALF * (y - APEX)) / (H - APEX);
function band(k: number) {
  const bottom = H - BAND * k;
  const top = bottom - BAND;
  const [hb, ht] = [half(bottom), half(top)];
  return { top, bottom, mid: (top + bottom) / 2, path: `M ${180 - hb} ${bottom} L ${180 + hb} ${bottom} L ${180 + ht} ${top} L ${180 - ht} ${top} Z` };
}
const bands = LEVELS.map((_, k) => band(k));
const hue = (k: number) => 250 - k * 42;

const evaded = (k: number) => k < step.value;
const current = computed(() => LEVELS[selected.value]);
const surviving = computed(() => LEVELS.length - step.value);
</script>

<template>
  <Explorable title="The attacker adapts" test-id="pyramid-explorer">
    <template #controls>
      <div class="flex items-center gap-1.5 text-xs">
        <button
          type="button"
          class="rounded-md px-2 py-0.5 font-medium ring-1 ring-border transition-colors hover:bg-muted disabled:opacity-40"
          :disabled="step === 0"
          @click="step--"
        >
          Back
        </button>
        <button
          type="button"
          class="rounded-md bg-primary px-2.5 py-0.5 font-medium text-primary-foreground shadow-xs transition-opacity disabled:opacity-40"
          :disabled="step === LEVELS.length - 1"
          data-test-id="pyramid-next"
          @click="
            step++;
            selected = step - 1;
          "
        >
          Attacker's next move
        </button>
      </div>
    </template>

    <div class="grid items-center gap-4 px-4 py-5 sm:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
      <svg viewBox="0 0 360 292" class="mx-auto h-auto w-full max-w-sm" role="img" aria-label="Pyramid of Pain">
        <defs>
          <pattern id="pyr-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <line x1="0" y1="0" x2="0" y2="6" stroke="currentColor" stroke-opacity="0.18" stroke-width="2" />
          </pattern>
        </defs>
        <g v-for="(b, k) in bands" :key="k" class="cursor-pointer" @click="selected = k" @mouseenter="selected = k">
          <path
            :d="b.path"
            class="transition-all duration-500"
            :style="{
              fill: evaded(k) ? 'var(--muted)' : `oklch(${0.72 - k * 0.03} 0.13 ${hue(k)} / ${selected === k ? 0.55 : 0.32})`,
              stroke: selected === k ? 'var(--foreground)' : 'var(--background)',
              strokeWidth: selected === k ? 1.5 : 2,
            }"
          />
          <path v-if="evaded(k)" :d="b.path" fill="url(#pyr-hatch)" class="text-foreground" />
          <text
            x="180"
            :y="b.mid + (k === LEVELS.length - 1 ? 9 : 4)"
            text-anchor="middle"
            :font-size="k >= 4 ? 11 : 12"
            font-weight="600"
            class="pointer-events-none transition-colors duration-500"
            :class="evaded(k) ? 'fill-muted-foreground' : 'fill-foreground'"
            :text-decoration="evaded(k) ? 'line-through' : undefined"
          >
            {{ k === 3 ? "Artifacts" : LEVELS[k].name }}
          </text>
        </g>
      </svg>

      <div class="space-y-3 text-sm">
        <div>
          <div class="flex items-baseline gap-2">
            <span class="font-semibold">{{ current.name }}</span>
            <span class="rounded-full px-2 py-px text-[11px] font-medium" :style="{ background: `oklch(0.72 0.13 ${hue(selected)} / 0.18)` }">{{
              current.pain
            }}</span>
          </div>
          <pre class="mt-2 overflow-x-auto rounded-lg border bg-muted/40 px-3 py-2 font-mono text-xs leading-relaxed">{{ current.match }}</pre>
        </div>
        <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          <dt class="text-muted-foreground">Attacker's move</dt>
          <dd>{{ current.move }}</dd>
          <dt class="text-muted-foreground">Cost to them</dt>
          <dd>{{ current.cost }}</dd>
          <dt class="text-muted-foreground">This rule</dt>
          <dd :class="evaded(selected) ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'">
            {{ evaded(selected) ? "evaded" : "still fires" }}
          </dd>
        </dl>
        <ol class="space-y-1 border-t pt-3 text-xs">
          <li v-for="k in step" :key="k" class="flex gap-2 text-muted-foreground">
            <span class="font-mono tabular-nums text-foreground">{{ k }}.</span>
            {{ LEVELS[k - 1].move }}, {{ LEVELS[k - 1].cost }}
          </li>
          <li v-if="step === 0" class="text-muted-foreground">Every rule fires on the first run. Press the button to let the attacker respond.</li>
        </ol>
      </div>
    </div>

    <template #caption>
      <template v-if="step === LEVELS.length - 1">
        After five changes, only the rule on behaviour still detects the attack, because reading LSASS memory is the goal itself. Changing that means choosing a
        different technique, which is the pain the pyramid is named for.
      </template>
      <template v-else>
        {{ surviving }} of {{ LEVELS.length }} levels still detect the attack. Each move costs the attacker
        {{ step === 0 ? "little" : LEVELS[step - 1].cost }} and retires every rule below it.
      </template>
    </template>
  </Explorable>
</template>
