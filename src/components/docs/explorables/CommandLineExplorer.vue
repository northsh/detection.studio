<script setup lang="ts">
/**
 * One certutil download typed five ways: what cmd.exe passes on, what Sysmon
 * records, what certutil reads, and which Sigma tests match the record.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { PRESETS, afterCmd, argTest, argv, containsTest, windashTest } from "@/lib/explorables/cmdline";

const id = ref<string>(PRESETS[0].id);
const typed = computed(() => PRESETS.find((p) => p.id === id.value)!.typed);
const record = computed(() => afterCmd(typed.value));
const args = computed(() => argv(record.value));
const runs = computed(() => argTest(args.value, "urlcache"));

const tests = computed(() => [
  { label: "CommandLine|contains: '-urlcache'", hit: containsTest(record.value, "-urlcache") },
  { label: "CommandLine|contains|windash: '-urlcache'", hit: windashTest(record.value, "-urlcache") },
]);
const missed = computed(() => tests.value.filter((t) => runs.value && !t.hit).map((t) => t.label));
</script>

<template>
  <Explorable title="One download command, typed five ways" test-id="command-line-explorer">
    <template #controls>
      <ExSegmented v-model="id" label="typed" :options="PRESETS.map((p) => ({ value: p.id, label: p.label }))" />
    </template>

    <dl class="grid grid-cols-1 gap-x-4 gap-y-1 px-4 py-5 text-xs sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-y-2.5">
      <dt class="text-muted-foreground">Typed at cmd.exe</dt>
      <dd class="mb-2 break-all font-mono sm:mb-0">{{ typed }}</dd>
      <dt class="text-muted-foreground">Sysmon CommandLine</dt>
      <dd class="mb-2 break-all font-mono sm:mb-0">{{ record }}</dd>
      <dt class="text-muted-foreground">certutil reads</dt>
      <dd class="mb-2 flex min-w-0 flex-wrap gap-1 sm:mb-0">
        <code v-for="(a, i) in args" :key="i" class="break-all rounded border px-1.5 py-0.5 font-mono">{{ a }}</code>
      </dd>
      <template v-for="t in tests" :key="t.label">
        <dt class="font-mono text-muted-foreground">{{ t.label }}</dt>
        <dd class="mb-2 sm:mb-0" :class="runs && !t.hit ? 'font-semibold text-rose-600 dark:text-rose-400' : ''">
          {{ t.hit ? "match" : runs ? "no match, download missed" : "no match" }}
        </dd>
      </template>
    </dl>

    <template #caption>
      <template v-if="missed.length === 2"
        >Both rules miss a download that certutil runs. The record still holds the quotes, so only a rule on the program name or a looser pattern such as
        <code>url*cache</code> catches it.</template
      >
      <template v-else-if="missed.length"
        >The plain contains misses, because certutil accepts any of the dashes windash expands to. Add <code>|windash</code> to the rule.</template
      >
      <template v-else-if="record !== typed"
        >cmd.exe removed the carets before certutil started, so Sysmon records the clean line and both rules match.</template
      >
      <template v-else>Pick another form to see which rule stops matching.</template>
    </template>
  </Explorable>
</template>
