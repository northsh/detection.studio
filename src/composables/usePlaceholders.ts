import { pipelineAppliesTo } from "@/lib/pipelineScope";
import { revealRequest } from "@/lib/reveal";
import { planPlaceholders } from "@/lib/placeholders";
import type { useWorkspaceStore } from "@/stores/WorkspaceStore";

type Workspace = NonNullable<ReturnType<typeof useWorkspaceStore>["currentWorkspace"]>;

/**
 * Give an imported rule the lists its placeholders need. Returns the
 * toast's text and button when the workspace changed, and keeps the rule open.
 */
export function fillPlaceholders(workspace: Workspace, rule: string) {
  const fs = workspace.fileStore();
  const siem = workspace.sigmaStore().selected_siem;
  const plan = planPlaceholders(rule, fs.files, (text) => pipelineAppliesTo(text, siem));
  if (!plan) return null;
  const open = fs.currentlyOpenFileId;
  let id = plan.fileId;
  if (id) {
    fs.updateFile(id, plan.content);
    fs.getFile(id)!.off = false;
  } else {
    id = fs.addFile({ name: plan.name, content: plan.content, type: "pipeline" });
    if (open) fs.openFile(open);
  }
  return placeholderToast(workspace, id);
}

/** Says which file holds the lists, with a button that opens it */
export function placeholderToast(workspace: Workspace, fileId: string) {
  const fs = workspace.fileStore();
  return {
    description: `This rule needs lists from your environment. Replace the REPLACE_ values in ${fs.getFile(fileId)?.name}.yml.`,
    duration: 12_000,
    action: {
      label: "Open it",
      onClick: () => {
        fs.openFile(fileId);
        const lines = fs.getFile(fileId)?.content.split("\n") ?? [];
        revealRequest.value = { fileId, line: lines.findIndex((l) => /^\s*- "?REPLACE_/.test(l)) + 1 || 1 };
      },
    },
  };
}
