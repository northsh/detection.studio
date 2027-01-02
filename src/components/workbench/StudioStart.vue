<script setup lang="ts">
/** The editor with no file open: events to match against, a rule from the browser, or a new one */
import { computed } from "vue";
import { PhBooks, PhCaretRight, PhDatabase, PhFilePlus, PhMonitorPlay, PhUploadSimple } from "@phosphor-icons/vue";
import { useDataUpload } from "@/composables/useDataUpload";
import { useNewFile } from "@/composables/useNewFile";
import { logsIn } from "@/lib/insights/logsIn";
import { parseSample } from "@/lib/sampleData";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const store = useWorkspaceStore();
const { open: upload, reading } = useDataUpload();
const { newFile } = useNewFile();

const text = computed(() => store.currentWorkspace.dataStore().current_data_frame ?? "");
const sample = computed(() => (text.value ? parseSample(text.value, 5000) : null));
const logs = computed(() => logsIn(sample.value?.events ?? []));
const loaded = computed(() => {
  const n = sample.value?.events.length;
  if (!n) return "Events loaded";
  return `${n.toLocaleString("en")}${sample.value?.truncated ? " or more" : ""} event${n === 1 ? "" : "s"} loaded`;
});

const rows = computed(() => {
  const browse = logs.value.length
    ? { title: "Browse rules for these events", note: "Filtered to the logs in your data", to: { path: "/browser", query: { log: logs.value.join(",") } } }
    : { title: "Browse rules", note: "SigmaHQ, Labs and other publishers", to: { path: "/browser" } };
  const rule = { icon: PhFilePlus, title: "Write a rule", note: "From a process creation template", run: () => newFile("sigma", "process_creation") };
  if (text.value) return [{ icon: PhBooks, ...browse }, rule];
  return [
    {
      icon: PhUploadSimple,
      title: reading.value ? "Reading the file" : "Upload events",
      note: "JSON, NDJSON, CSV or EVTX, also as .gz. Files stay in the browser",
      run: () => upload(),
    },
    { icon: PhMonitorPlay, title: "Use an attack recording", note: "Events from Atomic Red Team tests in Labs", to: { path: "/labs" } },
    { icon: PhBooks, ...browse },
    rule,
  ];
});
</script>

<template>
  <div class="min-h-0 flex-1 overflow-y-auto" data-test-id="studio-start">
    <div class="mx-auto flex min-h-full w-full max-w-md flex-col justify-center px-4 py-6">
      <h3 class="flex items-center gap-2 text-base font-semibold">
        <PhDatabase v-if="text" weight="duotone" class="size-5 text-primary" />{{ text ? loaded : "Match rules against events" }}
      </h3>
      <ul class="mt-3 divide-y overflow-hidden rounded-lg border bg-card">
        <li v-for="(row, i) in rows" :key="row.title">
          <component
            :is="'to' in row && row.to ? 'router-link' : 'button'"
            v-bind="'to' in row && row.to ? { to: row.to } : { type: 'button', disabled: reading }"
            class="group flex w-full items-center gap-3 px-3 py-2.5 text-left hover:bg-accent/60 focus-visible:bg-accent/60 focus-visible:outline-none"
            @click="'run' in row && row.run()"
          >
            <component
              :is="row.icon"
              weight="duotone"
              class="size-6 shrink-0"
              :class="i ? 'text-muted-foreground group-hover:text-foreground' : 'text-primary'"
            />
            <span class="min-w-0 flex-1">
              <span class="block text-sm font-medium">{{ row.title }}</span>
              <span class="block text-xs text-muted-foreground">{{ row.note }}</span>
            </span>
            <PhCaretRight class="size-3.5 shrink-0 text-muted-foreground" />
          </component>
        </li>
      </ul>
    </div>
  </div>
</template>
