import { useFileDialog } from "@vueuse/core";
import { toast } from "vue-sonner";
import { EVTX_ERROR_MESSAGE, handleDataFile } from "@/lib/dataFileHandler";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

/**
 * The file dialog that loads sample events into the current workspace. The
 * evaluator tells JSON, NDJSON and CSV apart from the contents. `.evtx` can be
 * picked so that it gets an answer instead of a greyed-out file.
 */
export function useDataUpload() {
  const workspace = useWorkspaceStore();
  const { open, onChange } = useFileDialog({
    accept: "application/json,.json,.ndjson,.jsonl,text/csv,.csv,application/x-evtx,.evtx",
    directory: false,
    // The same file can be picked again after an edit
    reset: true,
  });
  onChange(async (files: FileList | null) => {
    if (!files?.length) return;
    const data = workspace.currentWorkspace?.dataStore();
    const content = await handleDataFile(files[0]);
    if (content === null) toast.error("The file was not loaded", { description: EVTX_ERROR_MESSAGE });
    else data?.setCurrentDataFrame(content);
  });
  return open;
}
