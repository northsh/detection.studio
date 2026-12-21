<script setup lang="ts">
/**
 * A web shell runs whoami through different launchers. Each arrow is one
 * Sysmon event 1, and each rule reads one event at a time.
 */
import { computed, ref } from "vue";
import Explorable from "./Explorable.vue";
import ExSegmented from "./ExSegmented.vue";
import { CHAINS, RULES, firesOn, hops } from "@/lib/explorables/processTree";

const id = ref(CHAINS[0].id);
const chain = computed(() => CHAINS.find((c) => c.id === id.value)!);
const events = computed(() => hops(chain.value.procs));
const verdicts = computed(() => RULES.map((r) => ({ ...r, fires: firesOn(r, chain.value.procs), on: events.value.findIndex(r.test) })));
const silent = computed(() => verdicts.value.filter((v) => !v.fires).length);
</script>

<template>
  <Explorable title="A web shell running whoami" test-id="process-tree-explorer">
    <template #controls>
      <ExSegmented v-model="id" label="launcher" :options="CHAINS.map((c) => ({ value: c.id, label: c.label }))" />
    </template>

    <div class="grid gap-6 px-4 py-5 md:grid-cols-2">
      <ol class="list-none space-y-2 p-0 text-xs">
        <li v-for="(h, i) in events" :key="i" class="rounded-lg border px-3 py-2">
          <div class="mb-1 text-[11px] text-muted-foreground">Sysmon event 1, record {{ i + 1 }}</div>
          <div class="font-mono">
            <span class="text-muted-foreground">ParentImage</span> {{ h.parent.image }}<br />
            <span class="text-muted-foreground">Image</span> {{ h.child.image }}<br />
            <span class="text-muted-foreground">CommandLine</span> {{ h.child.commandLine }}
          </div>
        </li>
      </ol>
      <table class="w-full self-start text-xs">
        <tbody>
          <tr v-for="v in verdicts" :key="v.id" class="border-b last:border-b-0">
            <td class="py-2 pr-3">{{ v.label }}</td>
            <td class="whitespace-nowrap py-2 text-right" :class="v.fires ? 'text-muted-foreground' : 'font-semibold text-rose-600 dark:text-rose-400'">
              {{ v.fires ? `fires on record ${v.on + 1}` : "silent" }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <template #caption>
      <template v-if="silent === 0">The direct launch is the one case every rule sees, because w3wp.exe is whoami's own parent.</template>
      <template v-else-if="id === 'bat'">
        The command line names a batch file, so the rule that looks for a tool on the shell's command line stays silent. Only the rule that alerts on any shell
        under w3wp.exe fires.
      </template>
      <template v-else>
        The launcher runs between w3wp.exe and whoami, so no single record holds both, and the pair rule is silent. Rules that match the first hop still fire.
      </template>
    </template>
  </Explorable>
</template>
