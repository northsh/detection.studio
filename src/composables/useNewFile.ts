/** Adding files to the current workspace: the file list's menu and the ⌘K palette both use these. */
import { computed } from "vue";
import sigmaFilterTemplate from "@/templates/SigmaFilterTemplate";
import sigmaPipelineTemplate from "@/templates/SigmaPipelineTemplate";
import { RULE_TEMPLATES } from "@/templates/ruleTemplates";
import { examplesFor } from "@/templates/pipelines/catalog";
import { supportedSiems } from "@/types/SIEMs";
import { LAB_EXAMPLES } from "@/composables/useStudioLab";
import { scenarioFiles } from "@/lib/lab/files";
import { useSettingsStore } from "@/stores/SettingsStore";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import type { FileItem, FileType } from "@/types/types";

export function useNewFile() {
  const workspace = useWorkspaceStore();
  const settings = useSettingsStore();
  const fs = computed(() => workspace.currentWorkspace?.fileStore());
  const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

  /** The rule a new filter or pipeline is written for */
  const activeRule = () => fs.value.getFile(sigma.value.active_sigma_rule_file_id);
  const ruleTemplate = (id: string) => RULE_TEMPLATES.find((t) => t.id === id);
  function contentOf(type: FileType, template: string, rule = activeRule()): string {
    if (type === "filter") return sigmaFilterTemplate(rule);
    if (type === "pipeline") return sigmaPipelineTemplate(rule);
    return (ruleTemplate(template) ?? RULE_TEMPLATES.find((t) => t.type === type) ?? RULE_TEMPLATES[0]).content(settings.defaultAuthor);
  }

  /** `rule` is what a filter or pipeline is written for, by default the active one */
  const newFile = (rule_type: FileType, template: string = "", rule?: FileItem) => {
    // Use the user's default template preference when creating a sigma rule with no explicit template
    const resolvedTemplate = rule_type === "sigma" && !template ? (settings.defaultTemplate !== "default" ? settings.defaultTemplate : "sigma") : template;

    fs.value.addFile({
      name: `new_${rule_type}_rule`,
      content: contentOf(rule_type, resolvedTemplate, rule),
      type: rule_type,
    });
  };

  /**
   * Pipeline examples for the selected SIEM, plus the generic ones.
   */
  const selectedSiem = computed(() => sigma.value?.selected_siem as string | undefined);
  const selectedSiemInfo = computed(() => supportedSiems.find((s) => s.id === selectedSiem.value));
  const selectedSiemName = computed(() => selectedSiemInfo.value?.name ?? selectedSiem.value);
  const pipelineExamples = computed(() => examplesFor(selectedSiem.value));

  const newPipeline = (exampleId: string, rule = activeRule()) => {
    const siem = selectedSiem.value || "splunk";
    const example = [...pipelineExamples.value.specific, ...pipelineExamples.value.generic].find((e) => e.id === exampleId);
    // "splunk-stats" → "splunk_stats_pipeline", "sql-table" on ClickHouse →
    // "clickhouse_table_pipeline", "rename-fields" → "rename_fields_pipeline".
    const base = example?.siems ? `${siem}-${exampleId.replace(/^[^-]+-/, "")}` : exampleId;
    return fs.value.addFile({
      name: `${base.replace(/-/g, "_")}_pipeline`,
      content: sigmaPipelineTemplate(rule, siem, exampleId),
      type: "pipeline",
    });
  };

  /**
   * Lab tests and the VM they run in. An example brings its rule along, so it
   * can be run and graded as it is.
   */
  function uniqueName(type: FileType, stem: string) {
    const taken = new Set(fs.value.files.filter((f) => f.type === type).map((f) => f.name));
    let name = stem;
    for (let n = 2; taken.has(name); n++) name = `${stem}_${n}`;
    return name;
  }

  function newLabExample(id: string) {
    const example = LAB_EXAMPLES.find((e) => e.id === id);
    if (!example) return;
    const { test, rules } = scenarioFiles(example.scenario);
    const ruleIds = rules.map((rule) => fs.value.addFile({ name: uniqueName(rule.type, rule.name), content: rule.content, type: rule.type }));
    // The rule is the one the query and the sample data pane follow, though the test file is the one in view
    if (ruleIds.length) sigma.value.active_sigma_rule_file_id = ruleIds[0];
    // Added last, so the test is the open file and the lab panel shows
    fs.value.addFile({ name: uniqueName("test", test.name), content: test.content, type: "test" });
  }

  const newLabFile = (type: "test" | "vm", name: string, content: string) => fs.value.addFile({ name: uniqueName(type, name), content, type });

  return { newFile, newPipeline, newLabExample, newLabFile, selectedSiemInfo, selectedSiemName, pipelineExamples };
}
