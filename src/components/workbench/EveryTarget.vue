<script setup lang="ts">
/** The active rule converted for every target: which of them can express it, and why the others cannot */
import { computed, ref } from "vue";
import { PhCheckCircle, PhCircleDashed, PhWarningCircle } from "@phosphor-icons/vue";
import { LoaderCircle } from "lucide-vue-next";
import { setOutput } from "@/composables/useWorkbench";
import { useTargetQueries } from "@/composables/useTargetQueries";
import { parseSigmaError } from "@/lib/sigmaError";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { supportedSiems } from "@/types/SIEMs";

const store = useWorkspaceStore();
const sigma = computed(() => store.currentWorkspace.sigmaStore());
// The selected target's pySigma stack is loaded already, so its answers come first
const ids = [...supportedSiems].sort((a, b) => a.name.localeCompare(b.name)).map((s) => s.id);
const { results } = useTargetQueries(() => ids);

const failedOnly = ref(false);
const rows = computed(() =>
  supportedSiems
    .map((s) => {
      const r = results.get(s.id);
      return { ...s, state: r?.state ?? "waiting", query: r?.query ?? "", error: r?.error ? parseSigmaError(r.error).message : "" };
    })
    .sort((a, b) => a.name.localeCompare(b.name))
    .filter((r) => !failedOnly.value || r.error),
);
const all = computed(() => [...results.values()]);
const done = computed(() => all.value.filter((r) => r.state === "done"));
const failed = computed(() => done.value.filter((r) => r.error).length);

function compare(target: string) {
  if (target !== sigma.value.selected_siem && !sigma.value.compare_targets.includes(target))
    sigma.value.compare_targets = [...sigma.value.compare_targets, target];
  setOutput("compare");
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col text-xs" data-test-id="every-target">
    <div class="flex h-7 shrink-0 items-center gap-3 border-b px-3">
      <p class="tabular-nums" data-test-id="every-target-status">
        <template v-if="done.length < ids.length">{{ done.length }} of {{ ids.length }} targets converted so far</template>
        <template v-else-if="failed">{{ ids.length - failed }} of {{ ids.length }} targets convert this rule</template>
        <template v-else>All {{ ids.length }} targets convert this rule</template>
      </p>
      <label v-if="failed" class="ml-auto flex items-center gap-1.5"><input v-model="failedOnly" type="checkbox" class="accent-primary" />Failures only</label>
    </div>
    <div class="min-h-0 flex-1 overflow-y-auto">
      <button
        v-for="row in rows"
        :key="row.id"
        type="button"
        class="grid w-full grid-cols-[1rem_minmax(8rem,12rem)_minmax(0,1fr)] items-center gap-2 border-b border-border/60 px-3 py-1 text-left hover:bg-muted/60"
        title="Compare this target"
        @click="compare(row.id)"
      >
        <LoaderCircle v-if="row.state === 'running'" class="size-4 animate-spin text-muted-foreground" aria-label="Converting" />
        <PhCircleDashed v-else-if="row.state === 'waiting'" class="size-4 text-muted-foreground" aria-label="Waiting" />
        <PhWarningCircle v-else-if="row.error" weight="fill" class="size-4 text-destructive" aria-label="Failed" />
        <PhCheckCircle v-else weight="fill" class="size-4 text-emerald-600 dark:text-emerald-500" aria-label="Converted" />
        <span class="flex min-w-0 items-center gap-2">
          <span class="flex size-3.5 shrink-0"><component :is="row.icon as any" v-if="row.icon" class="size-3.5" :class="row.colorClass" /></span
          ><span class="truncate font-medium">{{ row.name }}</span>
        </span>
        <span v-if="row.error" class="truncate" :title="row.error">{{ row.error }}</span>
        <code v-else class="truncate text-muted-foreground">{{ row.query.replace(/\s+/g, " ") }}</code>
      </button>
    </div>
  </div>
</template>
