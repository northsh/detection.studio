<script setup lang="ts">
/** The active rule for several targets, side by side. Loaded with the first comparison */
import { computed, onMounted } from "vue";
import TargetColumn from "./TargetColumn.vue";
import TargetSelect from "./TargetSelect.vue";
import { setOutput } from "@/composables/useWorkbench";
import { useTargetQueries } from "@/composables/useTargetQueries";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const store = useWorkspaceStore();
const sigma = computed(() => store.currentWorkspace.sigmaStore());
// The Studio's own target stays the first column
const others = computed(() => sigma.value.compare_targets.filter((t) => t !== sigma.value.selected_siem));
const targets = computed(() => [sigma.value.selected_siem, ...others.value]);
onMounted(() => {
  if (!others.value.length) sigma.value.compare_targets = [sigma.value.selected_siem === "splunk" ? "esql" : "splunk"];
});

const { results, converterFor } = useTargetQueries(() => targets.value);

function change(from: string, to: string) {
  if (from === sigma.value.selected_siem) sigma.value.selected_siem = to;
  else sigma.value.compare_targets = others.value.map((t) => (t === from ? to : t));
}
function remove(target: string) {
  if (targets.value.length < 3) return setOutput("query");
  if (target === sigma.value.selected_siem) select(others.value[0], false);
  else sigma.value.compare_targets = others.value.filter((t) => t !== target);
}
/** The target becomes the Studio's, and the one it replaces stays beside it */
function select(target: string, keep = true) {
  const s = sigma.value;
  const before = { target: s.selected_siem, pipeline: s.selected_pipelines[0] ?? "" };
  const pipeline = s.compare_pipelines[target];
  s.compare_targets = [...(keep ? [before.target] : []), ...others.value.filter((t) => t !== target)];
  if (keep) s.compare_pipelines = { ...s.compare_pipelines, [before.target]: before.pipeline };
  s.selected_siem = target;
  s.updateSelectedPipelines(pipeline ? [pipeline] : []);
}
const pipelineOf = (target: string) =>
  target === sigma.value.selected_siem ? (sigma.value.selected_pipelines[0] ?? "") : (sigma.value.compare_pipelines[target] ?? "");
function setPipeline(target: string, name: string) {
  if (target === sigma.value.selected_siem) sigma.value.updateSelectedPipelines(name ? [name] : []);
  else sigma.value.compare_pipelines = { ...sigma.value.compare_pipelines, [target]: name };
}
</script>

<template>
  <div class="flex h-full min-h-0 w-full overflow-x-auto" data-test-id="compare">
    <TargetColumn
      v-for="target in targets"
      :key="target"
      :target="target"
      :result="results.get(target)"
      :format="sigma.conversionFor(target).format"
      :taken="targets"
      :converter-for="converterFor"
      :pipeline="pipelineOf(target)"
      @update:pipeline="setPipeline(target, $event ?? '')"
      @change="change(target, $event)"
      @remove="remove(target)"
      @select="select(target)"
    />
    <div class="flex w-32 shrink-0 items-start border-l bg-(--pane-bar) p-1 text-xs">
      <TargetSelect :taken="targets" @update:model-value="sigma.compare_targets = [...others, $event]" />
    </div>
  </div>
</template>
