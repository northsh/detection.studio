/** Copies a published rule into the workspace, for the rule browser and the Studio's "+" menu */
import { toast } from "vue-sonner";
import { fillPlaceholders } from "@/composables/usePlaceholders";
import { fetchRuleText } from "@/lib/ruleText";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

export function useImportRule() {
  const store = useWorkspaceStore();

  /** Whether the rule is in the workspace now */
  async function importRule(rule: SigmaRule, text?: string): Promise<boolean> {
    try {
      const workspace = store.currentWorkspace;
      const fs = workspace.fileStore();
      const have = rule.id && fs.files.find((f) => f.type === "sigma" && f.content.includes(`id: ${rule.id}`));
      if (have) {
        fs.openFile(have.id);
        toast.info("The rule is in the workspace already", { description: rule.title, ...fillPlaceholders(workspace, have.content) });
        return true;
      }
      const content = text ?? (await fetchRuleText(rule));
      if (!content.trim()) throw new Error("The publisher's file is empty");
      const name = (rule.title || rule.id || "imported_rule")
        .trim()
        .toLowerCase()
        .replace(/[^\w\s-]/g, "")
        .replace(/\s+/g, "_");
      fs.openFile(fs.addFile({ name, content, type: "sigma" }));
      toast.success("Rule imported", { description: rule.title, ...fillPlaceholders(workspace, content) });
      return true;
    } catch (e) {
      toast.error("The rule was not imported", { description: e instanceof Error ? e.message : String(e) });
      return false;
    }
  }
  return { importRule };
}
