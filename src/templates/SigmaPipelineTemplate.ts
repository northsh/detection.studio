import type { FileItem } from "@/types/types";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { examplesFor, findExample, renderPipelineExample } from "@/templates/pipelines/catalog";

/**
 * A new pipeline file for the open rule.
 *
 * `exampleId` picks an entry of the pipeline catalogue; without one, the
 * selected SIEM's first example is used, or generic field renaming when the
 * SIEM has none. `kind` is the SIEM to write the pipeline for and defaults to
 * the workspace's selected SIEM.
 */
export default function sigmaPipelineTemplate(file: FileItem | undefined, kind?: string, exampleId?: string) {
  if (!kind) {
    kind = useWorkspaceStore().currentWorkspace?.sigmaStore()?.selected_siem || "splunk";
  }

  const example =
    (exampleId && findExample(exampleId)) || examplesFor(kind).specific[0] || findExample("rename-fields")!;

  return renderPipelineExample(example, file?.content, kind);
}
