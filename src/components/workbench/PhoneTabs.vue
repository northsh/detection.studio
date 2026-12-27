<script setup lang="ts">
/** The Studio on a phone: one pane at a time, chosen at the foot of the screen, with what the status bar says elsewhere */
import { computed } from "vue";
import { PhDatabase, PhFlask, PhMagnifyingGlassPlus, PhPencilSimpleLine, PhTerminalWindow, PhWarningCircle } from "@phosphor-icons/vue";
import { LoaderCircle } from "lucide-vue-next";
import { injectProblems } from "@/composables/useProblems";
import type { PhonePane } from "@/composables/usePhone";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const props = defineProps<{ lab: boolean }>();
const pane = defineModel<PhonePane>({ required: true });

const { problems } = injectProblems();
const store = useWorkspaceStore();
const sigma = computed(() => store.currentWorkspace.sigmaStore());
const stats = computed(() => sigma.value.search_results?.stats);

const tabs = computed(() => [
  { id: "editor" as const, name: "Editor", icon: PhPencilSimpleLine },
  props.lab
    ? { id: "output" as const, name: "Lab", icon: PhFlask }
    : {
        id: "output" as const,
        name: "Query",
        icon: PhTerminalWindow,
        busy: !sigma.value.isReady && !sigma.value.siem_conversion_error,
        wrong: !!sigma.value.siem_conversion_error,
        says: sigma.value.siem_conversion_error ? "Conversion failed" : undefined,
      },
  {
    id: "data" as const,
    name: "Data",
    icon: PhDatabase,
    count: sigma.value.is_data_loaded && stats.value ? stats.value.totalMatches : undefined,
    says: stats.value ? `${stats.value.totalMatches} of ${stats.value.totalRecords} matched` : undefined,
  },
  { id: "inspector" as const, name: "Inspector", icon: PhMagnifyingGlassPlus },
  {
    id: "problems" as const,
    name: "Problems",
    icon: PhWarningCircle,
    count: problems.value.length || undefined,
    wrong: problems.value.some((p) => p.severity === "error"),
  },
]);
</script>

<template>
  <nav class="flex h-13 shrink-0 border-t pb-[env(safe-area-inset-bottom)] select-none" role="tablist" aria-label="Panes" data-test-id="phone-tabs">
    <button
      v-for="tab in tabs"
      :key="tab.id"
      type="button"
      role="tab"
      :aria-selected="pane === tab.id"
      class="flex min-w-0 flex-1 flex-col items-center justify-center gap-0.5 text-[11px] focus-visible:bg-foreground/8 focus-visible:outline-none"
      :class="pane === tab.id ? 'font-semibold text-foreground' : 'text-muted-foreground'"
      @click="pane = tab.id"
    >
      <span class="flex h-5.5 items-center gap-1" :class="tab.wrong ? 'text-red-700 dark:text-red-400' : pane === tab.id && 'text-primary'">
        <LoaderCircle v-if="tab.busy" class="size-5 animate-spin" />
        <component :is="tab.icon" v-else :weight="pane === tab.id ? 'fill' : 'regular'" class="size-5.5" aria-hidden="true" />
        <span v-if="tab.count !== undefined" class="font-semibold tabular-nums" :aria-hidden="!!tab.says">{{ tab.count.toLocaleString("en") }}</span>
      </span>
      {{ tab.name }}<span v-if="tab.says" class="sr-only">, {{ tab.says }}</span>
    </button>
  </nav>
</template>
