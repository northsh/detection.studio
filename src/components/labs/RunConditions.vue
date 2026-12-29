<script setup lang="ts">
/** The test's runs as a table of systems and logging setups, and under it what the chosen run logged and with which configuration. */
import { computed, ref } from "vue";
import { ArrowUpRight, Check, CircleDashed, FileCode, Minus } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import ConfigurationDialog from "./ConfigurationDialog.vue";
import SensorIcon from "./SensorIcon.vue";
import SystemIcon from "./SystemIcon.vue";
import { conditions, loggingName, runMatrix, type LabsDetail, type LabsRun, type LabsSetups } from "@/lib/labs";

const props = defineProps<{ test: LabsDetail; setups: LabsSetups; run: LabsRun; definition: string }>();
const emit = defineEmits<{ pick: [run: LabsRun] }>();

const matrix = computed(() => runMatrix(props.test, props.setups));
const waiting = computed(() => matrix.value.systems.filter((s) => !s.recorded));
const list = computed(() => conditions(props.run, props.setups));
const configuration = computed(() => (props.run.configuration ? props.setups.configurations[props.run.configuration] : undefined));
const showing = ref(false);
const some = (n: number, one: string) => `${n.toLocaleString("en-GB")} ${n === 1 ? one : `${one}s`}`;
const short = (name: string) => name.replace("Windows Server", "Server").replace(/^(Domain controller), .*/, "$1");
</script>

<template>
  <section class="overflow-hidden rounded-lg border bg-card" aria-labelledby="conditions">
    <h2 id="conditions" class="border-b px-4 py-2.5 text-sm font-semibold">Systems and logging</h2>
    <div class="overflow-x-auto">
      <table class="w-full text-sm" data-test-id="labs-matrix">
        <thead>
          <tr class="border-b text-left text-xs">
            <th scope="col" class="px-4 py-2 font-medium text-muted-foreground max-sm:pr-1">
              <span class="max-sm:hidden">Logging</span><span class="sm:hidden">Events</span>
            </th>
            <th v-for="s in matrix.systems" :key="s.id" scope="col" class="px-2 py-2 font-medium" :class="!s.recorded && 'text-muted-foreground'">
              <span class="flex items-center gap-1.5" :title="s.name"
                ><SystemIcon :platform="s.platform" :kind="s.kind" class="max-sm:hidden" /><span class="sm:whitespace-nowrap">{{ short(s.name) }}</span></span
              >
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(setup, i) in matrix.setups" :key="setup" class="border-b last:border-b-0">
            <th scope="row" class="px-4 py-2 text-left font-normal max-sm:pr-1 max-sm:text-xs" :title="setups.setups[setup].description">
              {{ loggingName(setup) }}
            </th>
            <template v-for="s in matrix.systems" :key="s.id">
              <td v-if="s.recorded" class="p-1 max-sm:px-0.5">
                <template v-for="r in [matrix.run(s.id, setup)]" :key="setup">
                  <button
                    v-if="r"
                    type="button"
                    class="flex w-full items-center gap-2 rounded-md border px-2 py-1 text-left hover:bg-accent/60 max-sm:px-1.5"
                    :class="r === run ? 'border-foreground/60 bg-accent' : 'border-transparent'"
                    :aria-pressed="r === run"
                    @click="emit('pick', r)"
                  >
                    <Check class="size-3.5 shrink-0 text-muted-foreground max-sm:hidden" />
                    <span class="leading-tight sm:whitespace-nowrap">
                      <span class="block tabular-nums"
                        >{{ r.events.toLocaleString("en-GB") }}<span class="max-sm:sr-only">{{ r.events === 1 ? " event" : " events" }}</span></span
                      >
                      <span v-if="r.rules.length" class="block text-xs text-muted-foreground">{{ some(r.rules.length, "Labs rule") }}</span>
                    </span>
                  </button>
                  <Minus v-else class="mx-2 size-3.5 text-muted-foreground/60" aria-label="Not recorded" />
                </template>
              </td>
              <td v-else-if="i === 0" :rowspan="matrix.setups.length" class="border-l border-dashed px-3 py-2 align-middle text-xs text-muted-foreground">
                <span class="flex items-center gap-1.5"><CircleDashed class="size-4 shrink-0 max-sm:hidden" />Not yet validated</span>
              </td>
            </template>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="waiting.length" class="border-t px-4 py-2 text-xs text-muted-foreground">
      <a :href="definition" target="_blank" rel="noopener" class="underline decoration-border underline-offset-4 hover:decoration-foreground"
        >Atomic Red Team lists this test for {{ test.platforms.map((p) => ({ windows: "Windows", linux: "Linux", macos: "macOS" })[p] ?? p).join(", ")
        }}<ArrowUpRight class="mb-0.5 ml-0.5 inline size-3"
      /></a>
    </p>

    <div class="border-t p-4">
      <h3 class="flex flex-wrap items-center gap-x-2 text-sm font-medium">
        <SystemIcon :platform="setups.systems[run.system].platform" :kind="setups.systems[run.system].kind" />{{ setups.systems[run.system].name }}
        <span class="font-normal text-muted-foreground">{{ loggingName(run.logging) }}</span>
      </h3>
      <ul class="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
        <li v-for="c in list" :key="c.sensor" class="flex items-center gap-2" :class="!c.on && 'text-muted-foreground'">
          <SensorIcon :sensor="c.sensor" />
          <span class="min-w-0 flex-1">{{ c.label }}</span>
          <span class="text-xs" :class="c.on ? 'font-medium' : ''">{{ c.on ? "On" : "Off" }}</span>
        </li>
      </ul>
      <div v-if="configuration && run.configuration" class="mt-3 flex flex-wrap items-center gap-2">
        <Button v-if="configuration.text" size="sm" variant="outline" @click="showing = true"
          ><FileCode />{{ configuration.file }}<span v-if="configuration.earlier" class="font-normal text-muted-foreground">earlier version</span></Button
        >
        <Button v-else as-child size="sm" variant="outline"
          ><a :href="configuration.url" target="_blank" rel="noopener"><FileCode />{{ configuration.file }}<ArrowUpRight /></a
        ></Button>
        <ConfigurationDialog v-if="configuration.text" v-model:open="showing" :digest="run.configuration" :configuration="configuration" />
      </div>
    </div>
  </section>
</template>
