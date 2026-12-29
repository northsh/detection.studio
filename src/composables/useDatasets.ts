/** The recorded attacks that suit the active rule, for the Studio's empty Data pane */
import { computed, onScopeDispose, ref, shallowRef, watch } from "vue";
import { toast } from "vue-sonner";
import { readRule } from "@/composables/useInspector";
import { setPane } from "@/composables/useWorkbench";
import { findDatasets, type Dataset } from "@/lib/insights/datasets";
import type { LogSource } from "@/lib/insights/logSource";
import { techniquesOf } from "@/lib/insights/recordings";
import { loadEventPart, loadLabsTechnique, techniqueOf } from "@/lib/labs";
import { evaluatorReady } from "@/lib/sigmaEngine";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

export function useDatasets() {
  const store = useWorkspaceStore();
  const sigma = computed(() => store.currentWorkspace.sigmaStore());
  const files = computed(() => store.currentWorkspace.fileStore().files);
  const text = computed(() => files.value.find((f) => f.id === sigma.value.active_sigma_rule_file_id)?.content ?? "");
  const techniques = ref<string[]>([]);
  const datasets = shallowRef<Dataset[] | null>(null);
  const error = ref("");
  /** The rule's logsource, detection and tags can be read */
  const hasRule = ref(false);

  let turn = 0;
  async function search() {
    const mine = ++turn;
    const { rule, problem } = readRule(text.value);
    // Half-typed YAML keeps the last list on screen
    if (problem) return;
    hasRule.value = !!rule?.detection;
    if (!rule?.detection) {
      datasets.value = null;
      return;
    }
    if (!evaluatorReady.value) return;
    techniques.value = techniquesOf(rule.tags);
    try {
      const found = await findDatasets((rule.logsource ?? {}) as LogSource, techniques.value, loadEventPart, async (events) => {
        const answer = await sigma.value.evaluateRule(text.value, events);
        return answer!.result;
      });
      if (mine !== turn) return;
      error.value = found.error ?? "";
      datasets.value = found.datasets;
    } catch (e) {
      if (mine === turn) error.value = e instanceof Error ? e.message : String(e);
    }
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  watch(
    [
      text,
      evaluatorReady,
      () => files.value.map((f) => (f.type === "filter" || f.type === "pipeline" ? `${f.off}${f.content}` : "")).join("\0"),
      () => sigma.value.selected_siem,
    ],
    (_, before) => {
      clearTimeout(timer);
      timer = setTimeout(search, before.length ? 400 : 0);
    },
    { immediate: true },
  );
  watch(
    () => sigma.value.active_sigma_rule_file_id,
    () => {
      datasets.value = null;
      error.value = "";
    },
  );
  onScopeDispose(() => {
    clearTimeout(timer);
    turn++;
  });

  const opening = ref("");
  /** Loads every event of a recording as the workspace's sample data */
  async function open(dataset: Dataset) {
    const data = store.currentWorkspace.dataStore();
    opening.value = dataset.id;
    try {
      const technique = await loadLabsTechnique(techniqueOf(dataset.id)!);
      const events = [...new Set(technique.tests[dataset.id].rules.map((r) => r.event))].sort((a, b) => a - b);
      data.setCurrentDataFrame(events.map((e) => JSON.stringify(technique.events[e])).join("\n"));
      setPane("data", true);
      toast.success(`Loaded ${events.length} recorded event${events.length === 1 ? "" : "s"}`, { description: `${dataset.id}: ${dataset.name}` });
    } catch (e) {
      toast.error("The recording was not loaded", { description: e instanceof Error ? e.message : String(e) });
    } finally {
      opening.value = "";
    }
  }

  return { text, hasRule, techniques, datasets, error, opening, open };
}
