/** Commands of the Studio page: files, conversion and sharing */
import { computed, watch } from "vue";
import {
  ArrowLeft,
  ArrowRight,
  CircleAlert,
  Columns3,
  Copy,
  Database,
  Download,
  FilePlus,
  Files,
  FolderInput,
  Import,
  LayoutDashboard,
  ListChecks,
  ListTodo,
  Maximize2,
  PanelRight,
  Replace,
  Save,
  Share,
  Trash,
  Undo2,
  WrapText,
  X,
} from "lucide-vue-next";
import { toast } from "vue-sonner";
import { useNewFile } from "@/composables/useNewFile";
import { useCommands, type Command } from "@/lib/commands";
import { maximise, resetLayout, setOutput, setPane, togglePane, toggleWrap, workbench } from "@/composables/useWorkbench";
import { download, queryKind, safeName } from "@/lib/bulkExport";
import { copyText, readClipboard } from "@/lib/clipboard";
import { fileTypeOf, isUnsaved, titleOf } from "@/lib/folder/files";
import { askToMove, deleteRequest, folderOf, openEntry, refreshFolder, revertFile, saveAll, saveFile, unsavedFiles } from "@/lib/folder/session";
import { reachable, remember } from "@/lib/recent";
import { parseSample } from "@/lib/sampleData";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { RULE_TEMPLATES } from "@/templates/ruleTemplates";
import { supportedSiems } from "@/types/SIEMs";

export interface StudioActions {
  convertAll: () => void;
  exportFiles: () => void;
  share: () => void;
  importLink: () => void;
  uploadData: () => void;
  chooseData: () => void;
  inspectorOpen: () => boolean;
  toggleInspector: () => void;
}

export function useStudioCommands(actions: StudioActions) {
  const store = useWorkspaceStore();
  const { newFile } = useNewFile();
  const workspace = computed(() => store.currentWorkspace);
  const fs = computed(() => workspace.value.fileStore());
  const file = computed(() => fs.value.getActiveFile());

  const noFile = () => (file.value ? undefined : "No file is open.");
  const notOnDisk = () => (file.value?.path ? undefined : workspace.value.folder ? "The file is not saved yet." : "Only for a folder on this computer.");
  const data = () => workspace.value.dataStore();
  const noData = () => (data().current_data_frame ? undefined : "The workspace has no sample data.");
  const query = () => (workspace.value.sigmaStore().siem_conversion_error ? "" : (workspace.value.sigmaStore().siem_query ?? ""));
  const noQuery = () => (query() ? undefined : "There is no query yet.");
  const activeRule = () => fs.value.getFile(workspace.value.sigmaStore().active_sigma_rule_file_id);
  const oneTab = () => (fs.value.openFiles.length > 1 ? undefined : "No other file is open.");
  function step(by: number) {
    const tabs = fs.value.openFiles;
    fs.value.openFile(tabs[(tabs.indexOf(fs.value.currentlyOpenFileId ?? "") + by + tabs.length) % tabs.length]);
  }
  /** Files that were open and still exist, the last one first */
  const closed = () =>
    reachable(workspace.value.recentFiles ?? [], fs.value.files, folderOf(workspace.value)?.entries).filter((f) => !fs.value.openFiles.includes(f.id));
  watch(
    () => file.value && [workspace.value.id, file.value.id, file.value.name, file.value.path].join("\n"),
    () => file.value && (workspace.value.recentFiles = remember(workspace.value.recentFiles ?? [], file.value)),
    { immediate: true },
  );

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
    {
      id: "file.copy",
      title: "Copy the file's contents",
      group: "File",
      keywords: "clipboard",
      icon: Copy,
      disabled: noFile,
      run: () => copyText(file.value!.content, "File copied"),
    },
    {
      id: "file.download",
      title: "Download the file",
      group: "File",
      keywords: "save yml",
      icon: Download,
      disabled: noFile,
      run: () => download(file.value!.content, `${file.value!.name}.yml`, "application/yaml"),
    },
    {
      id: "file.paste",
      title: "New file from the clipboard",
      group: "File",
      keywords: "paste rule yaml",
      icon: FilePlus,
      run: async () => {
        const text = (await readClipboard())?.replaceAll("\r\n", "\n");
        if (text === undefined) return;
        const type = fileTypeOf(text);
        if (!type) return toast.error("No Sigma file on the clipboard", { description: "Copy the YAML of a rule, a filter or a pipeline." });
        const name = titleOf(text)
          ?.toLowerCase()
          .replace(/[^\p{L}\p{N}]+/gu, "_")
          .replace(/^_+|_+$/g, "")
          .slice(0, 60);
        fs.value.addFile({ name: name || `pasted_${type}`, content: text, type });
      },
    },
    {
      id: "file.reopen",
      title: "Reopen the last closed file",
      group: "File",
      keywords: "tab undo",
      icon: Undo2,
      disabled: () => (closed().length ? undefined : "No closed file to open."),
      run: () => {
        const [last] = closed();
        if (last.path) openEntry(workspace.value, last.path);
        else fs.value.openFile(last.id);
      },
    },
    {
      id: "file.closeOthers",
      title: "Close the other files",
      group: "File",
      keywords: "tabs",
      icon: X,
      disabled: () => noFile() ?? (fs.value.openFiles.length > 1 ? undefined : "No other file is open."),
      run: () => fs.value.openFiles.filter((id) => id !== file.value!.id).forEach((id) => fs.value.closeFile(id)),
    },
    { id: "file.next", title: "Next open file", group: "Go to", keywords: "tab", icon: ArrowRight, disabled: oneTab, run: () => step(1) },
    { id: "file.previous", title: "Previous open file", group: "Go to", keywords: "tab", icon: ArrowLeft, disabled: oneTab, run: () => step(-1) },
    {
      id: "query.copy",
      title: "Copy the query",
      group: "Convert",
      keywords: "clipboard output",
      icon: Copy,
      disabled: noQuery,
      run: () => copyText(query(), "Query copied"),
    },
    {
      id: "query.download",
      title: "Download the query",
      group: "Convert",
      keywords: "save output",
      icon: Download,
      disabled: noQuery,
      run: () => {
        const sigma = workspace.value.sigmaStore();
        const kind = queryKind(sigma.selected_siem, sigma.selected_format, query());
        download(query(), `${safeName(fs.value.getFile(sigma.active_sigma_rule_file_id)?.name ?? "query")}.${kind.extension}`);
      },
    },
    {
      id: "data.paste",
      title: "Use the clipboard as sample data",
      group: "Data",
      keywords: "paste events json ndjson csv",
      icon: Database,
      run: async () => {
        const text = await readClipboard();
        if (text === undefined) return;
        if (!parseSample(text)?.events.length)
          return toast.error("No events on the clipboard", { description: "Copy JSON, NDJSON or CSV with a header line." });
        data().setCurrentDataFrame(text);
        setPane("data", true);
      },
    },
    {
      id: "data.regression",
      title: "Use the rule's SigmaHQ test events",
      group: "Data",
      keywords: "regression validation",
      icon: Database,
      disabled: () => (/^regression_tests_path:/m.test(activeRule()?.content ?? "") ? undefined : "The rule names no SigmaHQ test."),
      run: async () => {
        await workspace.value.sigmaStore().loadValidationData();
        if (data().current_data_frame) setPane("data", true);
      },
    },
    {
      id: "data.copy",
      title: "Copy the sample data",
      group: "Data",
      icon: Copy,
      disabled: noData,
      run: () => copyText(data().current_data_frame!, "Sample data copied"),
    },
    {
      id: "data.download",
      title: "Download the sample data",
      group: "Data",
      icon: Download,
      disabled: noData,
      run: () => {
        const text = data().current_data_frame!;
        const start = text.trimStart()[0];
        const ext = start === "[" ? "json" : start === "{" ? "ndjson" : "csv";
        download(text, `sample_data.${ext}`);
      },
    },
    {
      id: "data.clear",
      title: "Clear the sample data",
      group: "Data",
      keywords: "remove delete events",
      icon: Trash,
      disabled: noData,
      danger: true,
      run: () => data().clearCurrentDataFrame(),
    },
    {
      id: "view.wrap",
      title: "Wrap long lines",
      group: "View",
      keywords: "word editor",
      icon: WrapText,
      checked: () => workbench.wrap,
      run: toggleWrap,
    },
    ...RULE_TEMPLATES.map((t) =>
      fresh(t.id, `New ${t.type === "correlation" ? "correlation" : "rule"}: ${t.title}`, t.type, t.id, `sigma rule ${t.product} ${t.log}`),
    ),
    fresh("filter", "New filter", "filter", "", "sigma exclusion"),
    fresh("pipeline", "New pipeline", "pipeline", "", "sigma field mapping"),
    { id: "convert.all", title: "Convert all rules…", group: "Convert", keywords: "bulk export queries", icon: ListChecks, run: actions.convertAll },
    {
      id: "view.files",
      title: "File list",
      group: "View",
      keywords: "show hide pane explorer",
      icon: Files,
      checked: () => workbench.open.files,
      run: () => togglePane("files"),
    },
    {
      id: "view.inspector",
      title: "Inspector",
      group: "View",
      keywords: "show hide pane fields similar recordings sigmahq insight",
      icon: PanelRight,
      shortcut: "mod+i",
      checked: () => actions.inspectorOpen(),
      run: actions.toggleInspector,
    },
    {
      id: "problems",
      title: "Problems",
      group: "View",
      keywords: "show hide pane errors warnings lint validate check sarif",
      icon: CircleAlert,
      checked: () => workbench.open.problems,
      run: () => togglePane("problems"),
    },
    {
      id: "view.data",
      title: "Sample data",
      group: "View",
      keywords: "show hide pane events",
      icon: Database,
      disabled: () => (workspace.value.dataStore().current_data_frame ? undefined : "The workspace has no sample data."),
      checked: () => workbench.open.data && !!workspace.value.dataStore().current_data_frame,
      run: () => togglePane("data"),
    },
    {
      id: "view.maximise",
      title: "Fill the window with the pane in use",
      group: "View",
      keywords: "maximise maximize zoom restore full",
      icon: Maximize2,
      shortcut: "mod+shift+f",
      checked: () => !!workbench.maximised,
      disabled: () =>
        workbench.maximised || ["editor", "output", "data", "problems", "inspector"].includes(workbench.active ?? "") ? undefined : "Click a pane first.",
      run: () => maximise(workbench.maximised ?? workbench.active),
    },
    { id: "view.reset", title: "Reset the layout", group: "View", keywords: "panes default sizes", icon: LayoutDashboard, run: resetLayout },
    {
      id: "convert.compare",
      title: "Compare targets side by side",
      group: "Convert",
      keywords: "columns split siem",
      icon: Columns3,
      checked: () => workbench.output === "compare",
      run: () => setOutput(workbench.output === "compare" ? "query" : "compare"),
    },
    {
      id: "convert.every",
      title: "Check the rule against every target",
      group: "Convert",
      keywords: "support backends siem",
      icon: ListTodo,
      checked: () => workbench.output === "all",
      run: () => setOutput(workbench.output === "all" ? "query" : "all"),
    },
    {
      id: "data.upload",
      title: "Upload sample data",
      group: "Data",
      keywords: "events json ndjson csv evtx windows event log test",
      icon: Database,
      run: actions.uploadData,
    },
    {
      id: "data.recording",
      title: "Use an attack recording as sample data",
      group: "Data",
      keywords: "labs dataset atomic red team events match",
      icon: Database,
      disabled: () => (workspace.value.dataStore().current_data_frame ? "Clear the workspace's sample data first." : undefined),
      run: actions.chooseData,
    },
    ...supportedSiems.map((s): Command => ({
      id: `convert.${s.id}`,
      title: `Convert to ${s.name}`,
      group: "Convert",
      keywords: `${s.company ?? ""} ${s.id} siem target`,
      icon: s.icon as unknown as Command["icon"],
      checked: () => workspace.value.sigmaStore().selected_siem === s.id,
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
