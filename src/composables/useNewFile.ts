/** Adding files to the current workspace: the file list's menu and the ⌘K palette both use these. */
import { computed } from "vue";
import sigmaTemplate from "@/templates/SigmaRuleTemplate";
import sigmaNetworkTemplate from "@/templates/SigmaNetworkTemplate";
import sigmaRegistryTemplate from "@/templates/SigmaRegistryTemplate";
import sigmaFileEventTemplate from "@/templates/SigmaFileEventTemplate";
import eventCountCorrelationTemplate from "@/templates/CorrelationRules/EventCountTemplate";
import valueCountCorrelationTemplate from "@/templates/CorrelationRules/ValueCountTemplate";
import temporalCorrelationTemplate from "@/templates/CorrelationRules/TemporalTemplate";
import sigmaFilterTemplate from "@/templates/SigmaFilterTemplate";
import sigmaPipelineTemplate from "@/templates/SigmaPipelineTemplate";
import { examplesFor } from "@/templates/pipelines/catalog";
import { supportedSiems } from "@/types/SIEMs";
import { LAB_EXAMPLES } from "@/composables/useStudioLab";
import { scenarioFiles } from "@/lib/lab/files";
import { useSettingsStore } from "@/stores/SettingsStore";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import type { FileType } from "@/types/types";

export function useNewFile() {
  const workspace = useWorkspaceStore();
  const settings = useSettingsStore();
  const fs = computed(() => workspace.currentWorkspace?.fileStore());
  const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

  const templates: Record<string, () => string> = {
    sigma: () => sigmaTemplate(settings.defaultAuthor),
    process_creation: () => sigmaTemplate(settings.defaultAuthor),
    network_connection: () => sigmaNetworkTemplate(settings.defaultAuthor),
    registry_event: () => sigmaRegistryTemplate(settings.defaultAuthor),
    file_event: () => sigmaFileEventTemplate(settings.defaultAuthor),
    correlation: eventCountCorrelationTemplate,
    filter: () => sigmaFilterTemplate(fs.value.getFile(sigma.value.active_sigma_rule_file_id)),
    pipeline: () => sigmaPipelineTemplate(fs.value.getFile(sigma.value.active_sigma_rule_file_id)),
    eventCount: eventCountCorrelationTemplate,
    valueCount: valueCountCorrelationTemplate,
    temporal: temporalCorrelationTemplate,
  };

  const newFile = (rule_type: FileType, template: string = "") => {
    // Use the user's default template preference when creating a sigma rule with no explicit template
    const resolvedTemplate = rule_type === "sigma" && !template ? (settings.defaultTemplate !== "default" ? settings.defaultTemplate : "sigma") : template;

    fs.value.addFile({
      name: `new_${rule_type}_rule`,
      content: (templates[resolvedTemplate] ?? templates[rule_type] ?? templates["sigma"])() as string,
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

  const newPipeline = (exampleId: string) => {
    const siem = selectedSiem.value || "splunk";
    const example = [...pipelineExamples.value.specific, ...pipelineExamples.value.generic].find((e) => e.id === exampleId);
    // "splunk-stats" → "splunk_stats_pipeline", "sql-table" on ClickHouse →
    // "clickhouse_table_pipeline", "rename-fields" → "rename_fields_pipeline".
    const base = example?.siems ? `${siem}-${exampleId.replace(/^[^-]+-/, "")}` : exampleId;
    fs.value.addFile({
      name: `${base.replace(/-/g, "_")}_pipeline`,
      content: sigmaPipelineTemplate(fs.value.getFile(sigma.value.active_sigma_rule_file_id), siem, exampleId),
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
