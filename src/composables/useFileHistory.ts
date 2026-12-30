/** Local file history in the Studio: follows the files of the open workspace, and brings versions back */
import { onBeforeUnmount, onMounted, reactive, watch } from "vue";
import { toast } from "vue-sonner";
import { moveLayout, workbench } from "@/composables/useWorkbench";
import { followFiles } from "@/lib/history/follow";
import { deletedFiles, historyOn, keyOf, record, rekey, sweep } from "@/lib/history/history";
import type { Version } from "@/lib/history/versions";
import { useWorkspaceStore, type Workspace } from "@/stores/WorkspaceStore";
import type { FileItem } from "@/types/types";

export const fileHistory = reactive({
  /** The editor pane shows the open file's versions instead of its text */
  open: false,
  /** The dialog with the workspace's deleted files */
  deleted: false,
});

export function showHistory(open: boolean) {
  if (open) follower?.flush();
  moveLayout(() => {
    fileHistory.open = open;
    if (open && workbench.maximised !== "editor") workbench.maximised = null;
    if (open) workbench.active = "editor";
  });
}

let follower: ReturnType<typeof followFiles> | undefined;

/** Puts an earlier text in the editor. The text it replaces becomes a version too, so this can be undone */
export function restoreVersion(workspace: Workspace, version: Version) {
  const fs = workspace.fileStore();
  const file = fs.files.find((f) => keyOf(f) === version.file);
  if (!file || file.content === version.text) return;
  const { id, content } = file;
  const put = (text: string) => {
    if (fs.getFile(id)?.content === text) return;
    follower?.restoring(id);
    fs.updateFile(id, text);
  };
  put(version.text);
  toast.success("Version restored", {
    description: workspace.folder ? "Save the file to write it to the folder." : undefined,
    action: { label: "Undo", onClick: () => put(content) },
  });
}

/** A deleted file as a new one, with its history. In a folder it is written once it is saved */
export async function bringBack(workspace: Workspace, version: Version) {
  const fs = workspace.fileStore();
  const taken = fs.files.some((f) => f.type === version.type && f.name === version.name);
  const name = taken ? `${version.name}_restored` : version.name;
  const id = fs.addFile({ name, type: version.type, content: version.text });
  await rekey(workspace.id, version.file, id);
  await record(workspace.id, { id, name, type: version.type }, version.text, "restored");
}

function offerBack(workspace: Workspace, file: FileItem) {
  if (!historyOn.value || !file.content.trim()) return;
  toast(`${file.name} deleted`, {
    action: {
      label: "Undo",
      onClick: async () => {
        const version = (await deletedFiles(workspace.id)).find((v) => v.file === keyOf(file));
        if (version) await bringBack(workspace, version);
      },
    },
  });
}

/** Call once, in the Studio */
export function useFileHistory() {
  const store = useWorkspaceStore();
  watch(
    () => store.currentWorkspace.id,
    (_id, _before, onCleanup) => {
      const workspace = store.currentWorkspace;
      const fs = workspace.fileStore();
      const mine = (follower = followFiles(workspace.id, fs.files));
      const stop = watch(
        // One long list, so that a key press compares strings and builds nothing
        () => fs.files.flatMap((f) => [f.id, f.path, f.name, f.content, f.saved]),
        () => mine.update(fs.files),
      );
      const unhook = fs.$onAction(({ name, args }) => {
        const file = name === "deleteFile" ? fs.files.find((f) => f.id === args[0]) : undefined;
        if (!file) return;
        mine.deleting({ ...file });
        // Files on disk are asked about before they are deleted
        if (!file.path) offerBack(workspace, { ...file });
      });
      onCleanup(() => {
        stop();
        unhook();
        mine.flush();
      });
    },
    { immediate: true },
  );

  const onHide = () => document.hidden && follower?.flush();
  onMounted(() => {
    document.addEventListener("visibilitychange", onHide);
    // Old versions can wait until the page has settled
    setTimeout(() => void sweep().catch(() => {}), 10_000);
  });
  onBeforeUnmount(() => {
    document.removeEventListener("visibilitychange", onHide);
    fileHistory.open = false;
  });
}
