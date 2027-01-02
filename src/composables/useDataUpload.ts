import { ref } from "vue";
import { useFileDialog } from "@vueuse/core";
import { toast } from "vue-sonner";
import { handleDataFile } from "@/lib/dataFileHandler";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

/**
 * The file dialog that loads sample events into the current workspace. The
 * evaluator tells JSON, NDJSON and CSV apart from the contents.
 */
export function useDataUpload() {
  const workspace = useWorkspaceStore();
  const reading = ref(false);
  const { open, onChange } = useFileDialog({
    accept: "application/json,.json,.ndjson,.jsonl,text/csv,.csv,application/x-evtx,.evtx,application/gzip,application/x-gzip,.gz",
    directory: false,
    // The same file can be picked again after an edit
    reset: true,
  });
  onChange(async (files: FileList | null) => {
    if (!files?.length) return;
    // Reading a large event log takes seconds: the events belong to the workspace they were picked in
    const data = workspace.currentWorkspace?.dataStore();
    reading.value = true;
    try {
      const { text, unreadable } = await handleDataFile(files[0]);
      data?.setCurrentDataFrame(text);
      if (unreadable) toast.warning(`${unreadable.toLocaleString("en")} damaged ${unreadable === 1 ? "record was" : "records were"} left out`);
    } catch (e) {
      toast.error("The file was not loaded", { description: e instanceof Error ? e.message : String(e) });
    } finally {
      reading.value = false;
    }
  });
  return { open, reading };
}
