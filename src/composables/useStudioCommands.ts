/** Commands of the Studio page: files, conversion and sharing */
import { computed } from "vue";
import { CircleAlert, Copy, Database, Download, FilePlus, FolderInput, Import, ListChecks, Replace, Save, Share, Trash, Undo2, X } from "lucide-vue-next";
import { toast } from "vue-sonner";
import { useNewFile } from "@/composables/useNewFile";
import { useCommands, type Command } from "@/lib/commands";
import { problemsOpen } from "@/composables/useProblems";
import { isUnsaved } from "@/lib/folder/files";
import { askToMove, deleteRequest, refreshFolder, revertFile, saveAll, saveFile, unsavedFiles } from "@/lib/folder/session";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { supportedSiems } from "@/types/SIEMs";

export interface StudioActions {
  convertAll: () => void;
  exportFiles: () => void;
  share: () => void;
  importLink: () => void;
  uploadData: () => void;
}

export function useStudioCommands(actions: StudioActions) {
  const store = useWorkspaceStore();
  const { newFile } = useNewFile();
  const workspace = computed(() => store.currentWorkspace);
  const fs = computed(() => workspace.value.fileStore());
  const file = computed(() => fs.value.getActiveFile());

  const noFile = () => (file.value ? undefined : "No file is open.");
  const notOnDisk = () => (file.value?.path ? undefined : workspace.value.folder ? "The file is not saved yet." : "Only for a folder on this computer.");
  const fresh = (id: string, title: string, type: Parameters<typeof newFile>[0], template = "", keywords = ""): Command => ({
    id: `new.${id}`,
    title,
    group: "New file",
    keywords: `create add ${keywords}`,
    icon: FilePlus,
    run: () => newFile(type, template),
  });

  useCommands([
    {
      id: "file.save",
      title: "Save the file",
      group: "File",
      keywords: "write disk",
      icon: Save,
      shortcut: "mod+s",
      disabled: noFile,
      run: () => {
        if (!workspace.value.folder) return toast("Saved as you type", { description: "This workspace is kept in the browser." });
        if (file.value && isUnsaved(file.value)) return saveFile(workspace.value, file.value.id);
      },
    },
    {
      id: "file.saveAll",
      title: "Save all files",
      group: "File",
      icon: Save,
      disabled: () => (unsavedFiles(workspace.value).length ? undefined : "Nothing to save."),
      run: () => saveAll(workspace.value),
    },
    {
      id: "file.revert",
      title: "Undo unsaved edits",
      group: "File",
      keywords: "revert discard reload",
      icon: Undo2,
      disabled: () => notOnDisk() ?? (isUnsaved(file.value!) ? undefined : "Nothing to undo."),
      run: () => revertFile(workspace.value, file.value!.id),
    },
    {
      id: "file.rename",
      title: "Rename the file",
      group: "File",
      keywords: "move",
      icon: FolderInput,
      disabled: () => noFile() ?? (workspace.value.folder ? notOnDisk() : undefined),
      run: () => (file.value!.path ? askToMove(workspace.value, file.value!.path) : fs.value.startRename(file.value!.id)),
    },
    { id: "file.duplicate", title: "Duplicate the file", group: "File", icon: Copy, disabled: noFile, run: () => fs.value.duplicateFile(file.value!.id) },
    { id: "file.close", title: "Close the file", group: "File", keywords: "tab", icon: X, disabled: noFile, run: () => fs.value.closeFile(file.value!.id) },
    { id: "file.closeAll", title: "Close all files", group: "File", keywords: "tabs", icon: X, disabled: noFile, run: () => fs.value.closeAllOpenFiles() },
    {
      id: "file.delete",
      title: "Delete the file",
      group: "File",
      keywords: "remove",
      icon: Trash,
      disabled: noFile,
      run: () => {
        if (file.value!.path) deleteRequest.value = { workspace: workspace.value, path: file.value!.path };
        else fs.value.deleteFile(file.value!.id);
      },
    },
    {
      id: "folder.refresh",
      title: "Read the folder again",
      group: "File",
      keywords: "refresh reload disk",
      icon: Replace,
      disabled: () => (workspace.value.folder ? undefined : "Only for a folder on this computer."),
      run: () => refreshFolder(workspace.value),
    },
    fresh("process", "New rule: process creation", "sigma", "process_creation", "sigma"),
    fresh("network", "New rule: network connection", "sigma", "network_connection", "sigma"),
    fresh("registry", "New rule: registry event", "sigma", "registry_event", "sigma"),
    fresh("file", "New rule: file event", "sigma", "file_event", "sigma"),
    fresh("eventCount", "New correlation: event count", "correlation", "eventCount", "sigma rule"),
    fresh("valueCount", "New correlation: value count", "correlation", "valueCount", "sigma rule"),
    fresh("temporal", "New correlation: temporal", "correlation", "temporal", "sigma rule"),
    fresh("filter", "New filter", "filter", "", "sigma exclusion"),
    fresh("pipeline", "New pipeline", "pipeline", "", "sigma field mapping"),
    { id: "convert.all", title: "Convert all rules…", group: "Convert", keywords: "bulk export queries", icon: ListChecks, run: actions.convertAll },
    {
      id: "problems",
      title: "Show problems",
      group: "File",
      keywords: "errors warnings lint validate check sarif",
      icon: CircleAlert,
      run: () => (problemsOpen.value = true),
    },
    { id: "data.upload", title: "Upload sample data", group: "Convert", keywords: "events json csv test", icon: Database, run: actions.uploadData },
    ...supportedSiems.map((s): Command => ({
      id: `convert.${s.id}`,
      title: `Convert to ${s.name}`,
      group: "Convert",
      keywords: `${s.company ?? ""} ${s.id} siem target`,
      icon: s.icon as unknown as Command["icon"],
      run: () => (workspace.value.sigmaStore().selected_siem = s.id),
    })),
    { id: "workspace.share", title: "Share the workspace as a link", group: "Workspace", keywords: "url copy", icon: Share, run: actions.share },
    { id: "workspace.import", title: "Open a share link", group: "Workspace", keywords: "import url", icon: Import, run: actions.importLink },
    {
      id: "workspace.export",
      title: "Export the workspace as a ZIP",
      group: "Workspace",
      keywords: "download sigma-cli",
      icon: Download,
      disabled: () => (workspace.value.folder ? "The files are already on this computer." : fs.value.files.length ? undefined : "The workspace has no files."),
      run: actions.exportFiles,
    },
  ]);
}
