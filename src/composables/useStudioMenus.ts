/** Menu entries that depend on the workspace: recent work, targets, output formats and what a file offers */
import { computed } from "vue";
import { useNewFile } from "@/composables/useNewFile";
import { allCommands, menuItem, type MenuEntry } from "@/lib/commands";
import { download } from "@/lib/bulkExport";
import { copyText } from "@/lib/clipboard";
import { dirName, isUnsaved } from "@/lib/folder/files";
import { askToMove, deleteRequest, folderOf, openEntry, revertFile, saveFile } from "@/lib/folder/session";
import { reachable } from "@/lib/recent";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import type { FileItem } from "@/types/types";

export function useStudioMenus() {
  const store = useWorkspaceStore();
  const { newFile, newPipeline } = useNewFile();
  const workspace = computed(() => store.currentWorkspace);
  const fs = computed(() => workspace.value.fileStore());

  /** Registered commands by the start of their id, or by their group. `drop` shortens titles the submenu's name already says */
  const group = (of: string, drop = /^(Convert to|Level:|Status:|Use the) /): MenuEntry[] =>
    allCommands()
      .filter((c) => c.id.startsWith(of) || c.group === of)
      .map((c) => {
        const title = c.title.replace(drop, "").replace(/ theme$/, "");
        return { ...c, title: title.charAt(0).toUpperCase() + title.slice(1) };
      });

  function recent(): MenuEntry[] {
    const w = workspace.value;
    const paths = folderOf(w)?.entries;
    const files = reachable(w.recentFiles ?? [], fs.value.files, paths).filter((f) => f.id !== fs.value.currentlyOpenFileId);
    const workspaces = store.recentWorkspaces.slice(0, 10);
    return [
      ...(workspaces.length ? [{ heading: "Workspaces" }] : []),
      ...workspaces.map((other) =>
        menuItem(`recent.${other.id}`, other.name, () => store.setCurrentWorkspace(other), { detail: other.folder ? "Folder" : undefined }),
      ),
      null,
      ...(files.length ? [{ heading: "Files" }] : []),
      ...files.slice(0, 10).map((f) =>
        menuItem(`recent.file.${f.path ?? f.id}`, f.name, () => (f.path ? openEntry(w, f.path) : fs.value.openFile(f.id)), {
          detail: f.path ? dirName(f.path) : undefined,
        }),
      ),
    ];
  }

  const targets = (): MenuEntry[] =>
    allCommands()
      .filter((c) => c.id.startsWith("convert.") && c.title.startsWith("Convert to "))
      .map((c) => ({ ...c, title: c.title.replace("Convert to ", ""), logo: true }));

  function formats(): MenuEntry[] {
    const sigma = workspace.value.sigmaStore();
    return Object.keys(sigma.backend_description?.formats ?? {}).map((name) =>
      menuItem(`format.${name}`, name, () => (sigma.selected_format = name), { checked: () => (sigma.selected_format || "default") === name }),
    );
  }

  /** What can be done with one file, open or not */
  function file(id: string, tab = false): MenuEntry[] {
    const w = workspace.value;
    const f = fs.value.getFile(id);
    if (!f) return [];
    const isRule = f.type === "sigma" || f.type === "correlation";
    const open = fs.value.openFiles;
    const others = open.filter((o) => o !== id);
    const right = open.slice(open.indexOf(id) + 1);
    const close = (ids: string[]) => [...ids].forEach((o) => fs.value.closeFile(o));
    // Store functions replace the items, so the one to change is looked up when it changes
    const toggle = () => {
      const now = fs.value.getFile(id);
      if (now) now.off = !now.off;
    };
    const item = (name: string, title: string, run: () => unknown, more = {}) => menuItem(`item.${name}`, title, run, more);
    const unchanged = () => (isUnsaved(f) ? undefined : "The file has no unsaved edits.");
    return [
      ...(tab
        ? [
            item("close", "Close", () => fs.value.closeFile(id)),
            item("closeOthers", "Close the others", () => close(others), { disabled: () => (others.length ? undefined : "No other file is open.") }),
            item("closeRight", "Close to the right", () => close(right), { disabled: () => (right.length ? undefined : "This is the last tab.") }),
            item("closeAll", "Close all", () => fs.value.closeAllOpenFiles()),
          ]
        : [item("open", "Open", () => fs.value.openFile(id))]),
      null,
      ...(isRule ? ruleFiles(f) : []),
      ...(f.type === "filter" || f.type === "pipeline" ? [item("applied", "Applied to the query", toggle, { checked: () => !f.off })] : []),
      null,
      ...(w.folder
        ? [
            item("save", f.path ? "Save" : "Save…", () => saveFile(w, id), { disabled: unchanged }),
            ...(f.path ? [item("revert", "Undo unsaved edits", () => revertFile(w, id), { disabled: unchanged })] : []),
          ]
        : []),
      null,
      item("copy", "Copy the contents", () => copyText(f.content, "File copied")),
      ...(f.path ? [item("path", "Copy the path", () => copyText(f.path!, "Path copied"))] : []),
      item("download", "Download", () => download(f.content, `${f.name}.yml`, "application/yaml")),
      null,
      item("duplicate", "Duplicate", () => fs.value.duplicateFile(id)),
      ...(f.path
        ? [
            item("move", "Rename or move…", () => askToMove(w, f.path!)),
            item("delete", "Delete…", () => (deleteRequest.value = { workspace: w, path: f.path! }), { danger: true }),
          ]
        : [
            item("rename", "Rename", () => rename(id), { disabled: () => (w.folder ? "The file gets its name when you save it." : undefined) }),
            item("delete", w.folder ? "Discard" : "Delete", () => fs.value.deleteFile(id), { danger: true }),
          ]),
    ];
  }

  function rename(id: string) {
    // The name is edited in the file list, which can be closed
    allCommands()
      .find((c) => c.id === "view.files" && !c.checked?.())
      ?.run();
    fs.value.startRename(id);
  }

  /** Files written from a rule: its filter and its pipelines */
  function ruleFiles(rule: FileItem): MenuEntry[] {
    const from = (title: string, run: () => unknown) => menuItem(`from.${title}`, title, run);
    return [
      from("New filter for this rule", () => newFile("filter", "", rule)),
      {
        label: "New pipeline for this rule",
        entries: () => [
          from("Rename its fields", () => newPipeline("rename-fields", rule)),
          from("Map its Sysmon log source", () => newPipeline("sysmon-logsource", rule)),
          from("Leave out hosts", () => newPipeline("exclude-hosts", rule)),
          from("Drop fields you don't collect", () => newPipeline("unsupported-fields", rule)),
        ],
      },
    ];
  }

  return { recent, targets, formats, group, file };
}
