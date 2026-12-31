<script setup lang="ts">
/** The systems the test applies to against the logging they ran with: tested or not yet, and what the chosen run logged */
import { computed, ref } from "vue";
import { Check, TriangleAlert } from "lucide-vue-next";
import { PhFilmStrip } from "@phosphor-icons/vue";
import ConfigurationDialog from "./ConfigurationDialog.vue";
import SystemIcon from "./SystemIcon.vue";
import { conditions, exitText, loggingName, platformName, runMatrix, type LabsDetail, type LabsRun, type LabsSetups } from "@/lib/labs";

const props = defineProps<{ test: LabsDetail; setups: LabsSetups; run: LabsRun }>();
const emit = defineEmits<{ pick: [run: LabsRun] }>();

const matrix = computed(() => runMatrix(props.test, props.setups));
const platforms = computed(() => {
  const { systems, setups } = matrix.value;
  return [...new Set(systems.map((s) => s.platform))].map((id) => ({
    id,
    name: platformName(id),
    systems: systems.filter((s) => s.platform === id),
    setups: setups.filter((setup) => props.setups.setups[setup].platform === id),
  }));
});
const columns = computed(() => Math.max(3, ...platforms.value.map((p) => p.systems.length)));
const gaps = computed(() => platforms.value.some((p) => !p.setups.length || p.systems.some((s) => p.setups.some((setup) => !matrix.value.run(s.id, setup)))));
const list = computed(() => conditions(props.run, props.setups));
const configuration = computed(() => (props.run.configuration ? props.setups.configurations[props.run.configuration] : undefined));
const names = (on: boolean) =>
  list.value
    .filter((c) => c.on === on)
    .map((c) => c.label)
    .join(", ");
/** The logo already says Windows. Windows 11 keeps it, as 11 alone says little */
const short = (name: string) =>
  name
    .replace("Windows Server ", "Server ")
    .replace(/^Domain controller, .*/, "Domain controller")
    .replace(" in a domain", ", domain")
    .replace(" in domain", ", domain");
const filmed = computed(() => new Set(props.test.clips?.map((c) => c.system)));
const showing = ref(false);
const some = (n: number, one: string) => `${n.toLocaleString("en-GB")} ${n === 1 ? one : `${one}s`}`;
</script>

<template>
  <div class="@container text-sm">
    <!-- One table with a heading per platform, so that the columns line up: auditd does not apply to Windows -->
    <div class="overflow-x-auto px-2 pb-2">
      <table
        class="w-full table-fixed border-separate border-spacing-1 text-xs"
        :style="{ minWidth: `${8.75 + columns * 3.75}rem` }"
        data-test-id="labs-matrix"
      >
        <colgroup>
          <col class="w-29 @md:w-40" />
          <col v-for="n in columns" :key="n" />
        </colgroup>
        <tbody v-for="p in platforms" :key="p.id" class="[&:not(:first-of-type)>tr:first-child>th]:pt-5">
          <tr>
            <th scope="col" class="px-2 pt-1 pb-1.5 text-left align-bottom font-medium">{{ p.name }}</th>
            <th
              v-for="s in p.systems"
              :key="s.id"
              scope="col"
              class="px-1 pt-1 pb-1.5 text-center align-top leading-tight"
              :class="s.id === run.system ? 'font-semibold' : 'font-normal text-muted-foreground'"
              :title="s.name"
            >
              <SystemIcon :platform="s.platform" :kind="s.kind" class="mx-auto mb-1.5 size-5!" :class="s.id === run.system && 'text-primary'" />
              {{ short(s.name) }}
              <PhFilmStrip v-if="filmed.has(s.id)" weight="duotone" class="mx-auto mt-1 size-4" aria-label="Filmed" />
            </th>
          </tr>
          <tr v-for="setup in p.setups" :key="setup">
            <th
              scope="row"
              class="px-2 text-left leading-tight"
              :class="setup === run.logging ? 'font-semibold' : 'font-normal text-muted-foreground'"
              :title="setups.setups[setup].description"
            >
              {{ loggingName(setup) }}
            </th>
            <td v-for="s in p.systems" :key="s.id" class="h-9 p-0">
              <template v-for="r in [matrix.run(s.id, setup)]" :key="setup">
                <button
                  v-if="r"
                  type="button"
                  class="flex h-9 w-full items-center justify-center gap-1.5 rounded-md tabular-nums focus-visible:outline-2 focus-visible:outline-primary"
                  :class="r === run ? 'bg-primary/25 font-semibold ring-1 ring-primary ring-inset' : 'bg-muted hover:bg-primary/15'"
                  :aria-pressed="r === run"
                  :aria-label="`${s.name}, ${loggingName(setup)}: ${r.exit ? 'ended with an error' : 'tested'}, ${some(r.events, 'event')}`"
                  :title="r.exit ? `${exitText(r.exit)}, ${some(r.events, 'event')}` : some(r.events, 'event')"
                  @click="emit('pick', r)"
                >
                  <TriangleAlert v-if="r.exit" class="size-3.5 shrink-0 text-orange-700 dark:text-orange-400" />
                  <Check v-else class="size-3.5 shrink-0 text-emerald-700 dark:text-emerald-400" />{{ r.events.toLocaleString("en-GB") }}
                </button>
                <span v-else class="block h-9 rounded-md border border-dashed border-muted-foreground/35" title="Not tested yet"
                  ><span class="sr-only">Not tested yet</span></span
                >
              </template>
            </td>
          </tr>
          <tr v-if="!p.setups.length">
            <td />
            <td v-for="s in p.systems" :key="s.id" class="h-9 p-0">
              <span class="block h-9 rounded-md border border-dashed border-muted-foreground/35" title="Not tested yet"
                ><span class="sr-only">Not tested yet</span></span
              >
            </td>
          </tr>
        </tbody>
      </table>
      <p class="flex flex-wrap gap-x-5 gap-y-1 px-3 pt-2 pb-1 text-xs text-muted-foreground" aria-hidden="true">
        <span class="flex items-center gap-1.5"><Check class="size-3.5 text-emerald-700 dark:text-emerald-400" />Tested, events logged</span>
        <span v-if="test.runs.some((r) => r.exit)" class="flex items-center gap-1.5"
          ><TriangleAlert class="size-3.5 text-orange-700 dark:text-orange-400" />Ended with an error</span
        >
        <span v-if="filmed.size" class="flex items-center gap-1.5"><PhFilmStrip weight="duotone" class="size-4" />Filmed</span>
        <span v-if="gaps" class="flex items-center gap-1.5"
          ><span class="h-3 w-4.5 rounded-[3px] border border-dashed border-muted-foreground/60" />Not tested yet</span
        >
      </p>
    </div>

    <h3 class="px-4 pt-3 pb-2 font-medium">{{ setups.systems[run.system].name }}, {{ loggingName(run.logging) }}</h3>
    <dl class="lab-facts px-4 pb-4">
      <template v-if="names(true)">
        <dt>Logged</dt>
        <dd>{{ names(true) }}</dd>
      </template>
      <template v-if="names(false)">
        <dt>Off</dt>
        <dd class="text-muted-foreground">{{ names(false) }}</dd>
      </template>
      <template v-if="configuration && run.configuration">
        <dt>Settings</dt>
        <dd>
          <button v-if="configuration.text" type="button" class="text-left text-primary hover:underline" @click="showing = true">
            {{ configuration.file }}{{ configuration.earlier ? ", earlier version" : "" }}
          </button>
          <a v-else :href="configuration.url" target="_blank" rel="noopener" class="text-primary hover:underline">{{ configuration.file }}</a>
          <ConfigurationDialog v-if="configuration.text" v-model:open="showing" :digest="run.configuration" :configuration="configuration" />
        </dd>
      </template>
      <template v-if="run.rules.length">
        <dt>Labs rules</dt>
        <dd class="tabular-nums">{{ run.rules.length }} matched</dd>
      </template>
    </dl>
  </div>
</template>
