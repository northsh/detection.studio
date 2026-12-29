<script setup lang="ts">
/** One line at the foot of the Studio: what is wrong, what the rule matched and what the converter is doing */
import { computed } from "vue";
import { useOnline } from "@vueuse/core";
import { PhCloudCheck, PhCloudSlash, PhDatabase, PhWarning, PhWarningCircle } from "@phosphor-icons/vue";
import { LoaderCircle } from "lucide-vue-next";
import { injectProblems } from "@/composables/useProblems";
import { setPane, togglePane, workbench } from "@/composables/useWorkbench";
import { findCommand } from "@/lib/commands";
import { offlineOn, storedTargets, studioStored } from "@/lib/offline";
import { evaluatorReady } from "@/lib/sigmaEngine";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { SIGMA_TARGETS } from "@/types/SIEMs";

const { problems, checked } = injectProblems();
const errors = computed(() => problems.value.filter((p) => p.severity === "error").length);

const store = useWorkspaceStore();
const sigma = computed(() => store.currentWorkspace.sigmaStore());
const target = computed(() => SIGMA_TARGETS.get(sigma.value.selected_siem));
const converter = computed(() => {
  if (sigma.value.siem_conversion_error) return "Conversion failed";
  return sigma.value.isReady ? target.value?.title : `Loading ${target.value?.title ?? "the converter"}`;
});
const version = computed(() => /==([\d.]+)/.exec([target.value?.requirement].flat()[0] ?? "")?.[1]);

const stats = computed(() => sigma.value.search_results?.stats);
const online = useOnline();
const stored = computed(() => offlineOn.value && studioStored.value && storedTargets.value.includes(sigma.value.selected_siem));
const count = (n: number, word: string) => `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;
const ITEM = "flex h-full items-center gap-1.5 px-2 hover:bg-foreground/8 focus-visible:bg-foreground/8 focus-visible:outline-none";
</script>

<template>
  <footer
    class="flex h-6 shrink-0 items-center overflow-hidden border-t text-[11px] whitespace-nowrap text-muted-foreground select-none"
    data-test-id="status-bar"
  >
    <button
      type="button"
      :class="ITEM"
      :aria-expanded="workbench.open.problems"
      aria-label="Problems"
      data-test-id="problem-count"
      @click="togglePane('problems')"
    >
      <template v-if="checked === null">Checking</template>
      <template v-else>
        <span class="flex items-center gap-1 tabular-nums" :class="errors > 0 && 'text-red-700 dark:text-red-400'"
          ><PhWarningCircle :weight="errors ? 'fill' : 'regular'" class="size-3.5" />{{ errors }}</span
        >
        <span class="flex items-center gap-1 tabular-nums" :class="problems.length > errors && 'text-amber-700 dark:text-amber-400'">
          <PhWarning :weight="problems.length > errors ? 'fill' : 'regular'" class="size-3.5" />{{ problems.length - errors }}
        </span>
      </template>
    </button>
    <button v-if="sigma.is_data_loaded" type="button" :class="ITEM" @click="setPane('data', true)">
      <PhDatabase class="size-3.5" />
      <span v-if="sigma.is_searching || !evaluatorReady">Evaluating</span>
      <span v-else-if="sigma.search_error" class="text-destructive">Not evaluated</span>
      <span v-else-if="stats" class="tabular-nums">{{ stats.totalMatches.toLocaleString("en") }} of {{ count(stats.totalRecords, "event") }} matched</span>
      <span v-else>Events loaded</span>
    </button>
    <button v-else type="button" :class="ITEM" class="font-medium text-primary" data-test-id="match-events" @click="findCommand('data.recording')?.run()">
      <PhDatabase weight="fill" class="size-3.5" />Match events
    </button>
    <div class="ml-auto flex h-full items-center">
      <span class="flex items-center gap-1.5 px-2" :class="sigma.siem_conversion_error && 'text-destructive'" data-test-id="converter-state">
        <LoaderCircle v-if="!sigma.isReady && !sigma.siem_conversion_error" class="size-3 animate-spin" />
        <span>{{ converter }}</span
        ><span v-if="sigma.isReady && version" class="tabular-nums max-sm:hidden" title="Version of the pySigma backend">{{ version }}</span>
      </span>
      <router-link to="/settings" :class="ITEM" class="max-sm:hidden" title="Offline settings">
        <template v-if="!online"><PhCloudSlash class="size-3.5" />Offline</template>
        <template v-else-if="stored"><PhCloudCheck class="size-3.5" />Works offline</template>
        <template v-else>Online</template>
      </router-link>
    </div>
  </footer>
</template>
