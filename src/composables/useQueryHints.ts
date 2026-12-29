/** The hints on the query in view: which show, and what taking one up does. */
import { computed } from "vue";
import { toast } from "vue-sonner";
import { useNewFile } from "@/composables/useNewFile";
import { outputNames } from "@/lib/outputFields";
import { queryHints, type QueryHint } from "@/lib/queryHints";
import { useSettingsStore } from "@/stores/SettingsStore";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

export function useQueryHints() {
  const workspace = useWorkspaceStore();
  const settings = useSettingsStore();
  const { newPipeline } = useNewFile();
  const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());
  const files = computed(() => workspace.currentWorkspace?.fileStore());

  const all = computed<QueryHint[]>(() => {
    if (!sigma.value || sigma.value.siem_conversion_error) return [];
    return queryHints({
      siem: sigma.value.selected_siem,
      format: sigma.value.selected_format,
      query: sigma.value.siem_query ?? "",
      rule: files.value?.getFile(sigma.value.active_sigma_rule_file_id)?.content,
      builtin: sigma.value.selected_pipelines,
      pipelines: (files.value?.files ?? []).filter((f) => f.type === "pipeline" && !f.off).map((f) => f.content),
      fields: outputNames(sigma.value.siem_fields ?? []),
    });
  });
  const hints = computed(() => all.value.filter((h) => !settings.hiddenHints.includes(h.id)));
  const hidden = computed(() => all.value.length - hints.value.length);

  function apply({ fix }: QueryHint) {
    if (!fix || !sigma.value) return;
    if (fix.type === "example") return void newPipeline(fix.id);
    const store = sigma.value;
    const before = store.selected_pipelines;
    store.updateSelectedPipelines([...before, fix.name]);
    toast(`Converting with ${fix.name}`, { action: { label: "Undo", onClick: () => store.updateSelectedPipelines(before) } });
  }

  function hide({ id, title }: QueryHint) {
    settings.hiddenHints = [...settings.hiddenHints, id];
    toast(`Hint hidden: ${title}`, { action: { label: "Undo", onClick: () => (settings.hiddenHints = settings.hiddenHints.filter((h) => h !== id)) } });
  }

  const showHidden = () => (settings.hiddenHints = []);

  return { hints, hidden, apply, hide, showHidden };
}
