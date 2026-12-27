/**
 * Folder workspaces: a workspace whose files are a folder on the reader's
 * computer. The folder's listing lives here, in memory. The workspace's file
 * store holds only the files in use (followFolder), so a repository of
 * thousands of rules never reaches localStorage, and unsaved edits survive a
 * reload. Nothing is written to disk until the reader saves.
 */
import { reactive, ref, shallowReactive } from "vue";
import { toast } from "vue-sonner";
import { useWorkspaceStore, type Workspace } from "@/stores/WorkspaceStore";
import type { FileItem } from "@/types/types";
import { record, rekey } from "@/lib/history/history";
import { hasPermission, loadHandle, moveEntry, pickFolder, readEntry, readFolder, removeEntry, saveHandle, writeEntry } from "./disk";
import { checkPath, followFolder, isUnsaved, parents, stem, suggestPath, type FolderEntry } from "./files";

export interface FolderSession {
  /**
   * reading: the first look at the folder. ready: listed. locked: the browser
   * wants a click before it lets us in again. missing: the folder was moved,
   * or this browser's data was cleared, so it has to be chosen again.
   */
  status: "reading" | "ready" | "locked" | "missing";
  handle: FileSystemDirectoryHandle | null;
  entries: Map<string, FolderEntry>;
  unreadable: string[];
  truncated: boolean;
  /** Folders open in the tree */
  open: Set<string>;
  /** Reads and writes take turns, so a listing made before a save cannot undo it */
  queue: Promise<unknown>;
  scannedAt: number;
}

const sessions = shallowReactive(new Map<string, FolderSession>());

/** The folder behind a workspace, once it was asked for with connectFolder() */
export const folderOf = (workspace?: Workspace | null) => (workspace?.folder ? sessions.get(workspace.id) : undefined);

// ── Questions for the reader, answered in FolderDialogs.vue ─────

/** A file that needs a path: its first save, or a move */
export const pathRequest = ref<{ workspace: Workspace; fileId: string; path: string; move: boolean } | null>(null);
/** A file about to be deleted from disk */
export const deleteRequest = ref<{ workspace: Workspace; path: string } | null>(null);
/** A save that would overwrite somebody else's change. `disk` is null when the file was deleted. */
export const conflictRequest = ref<{ workspace: Workspace; fileId: string; path: string; disk: string | null } | null>(null);

// ── Opening ─────────────────────────────────────────────────────

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

function inTurn<T>(session: FolderSession, run: () => Promise<T>): Promise<T> {
  const result = session.queue.then(run);
  session.queue = result.catch(() => {});
  return result;
}

/** Shows the folder picker and opens the choice as a workspace, the one it already has if it was opened before */
export async function openFolder(): Promise<Workspace | null> {
  const handle = await pickFolder();
  if (!handle) return null;
  const store = useWorkspaceStore();
  for (const w of store.availableWorkspaces) {
    if (!w.folder) continue;
    const known = sessions.get(w.id)?.handle ?? (await loadHandle(w.id).catch(() => undefined));
    if (!known || !(await known.isSameEntry(handle))) continue;
    store.setCurrentWorkspace(w);
    await attach(w, handle);
    return w;
  }
  const workspace = store.newFolderWorkspace(handle.name);
  await attach(workspace, handle);
  return workspace;
}

/** Choose the folder again for a workspace that lost it. Unsaved edits stay. */
export async function chooseFolderAgain(workspace: Workspace) {
  const handle = await pickFolder();
  if (handle) await attach(workspace, handle);
}

async function attach(workspace: Workspace, handle: FileSystemDirectoryHandle) {
  // Without IndexedDB (some private windows) the folder works until the tab closes
  await saveHandle(workspace.id, handle).catch((e) => console.warn("The folder will have to be chosen again after a reload:", e));
  const session = sessionFor(workspace);
  session.handle = handle;
  session.status = "reading";
  await refreshFolder(workspace);
}

function sessionFor(workspace: Workspace): FolderSession {
  let session = sessions.get(workspace.id);
  if (!session) {
    session = shallowReactive<FolderSession>({
      status: "reading",
      handle: null,
      entries: new Map(),
      unreadable: [],
      truncated: false,
      open: reactive(new Set<string>()),
      queue: Promise.resolve(),
      scannedAt: 0,
    });
    sessions.set(workspace.id, session);
  }
  return session;
}

/** Reconnects a folder workspace. `ask` shows the browser's permission prompt, which only a click may do. */
export async function connectFolder(workspace: Workspace, ask = false) {
  if (!workspace.folder) return;
  const session = sessionFor(workspace);
  if (session.status === "ready" && !ask) return refreshFolder(workspace);
  try {
    session.handle ??= (await loadHandle(workspace.id)) ?? null;
    if (!session.handle) {
      session.status = "missing";
      return;
    }
    if (!(await hasPermission(session.handle, "read", ask))) {
      session.status = "locked";
      return;
    }
    await refreshFolder(workspace);
  } catch (e) {
    console.error(e);
    session.status = "missing";
  }
}

// ── Following the disk ──────────────────────────────────────────

/** Looks at the folder again and brings the open files up to date */
export function refreshFolder(workspace: Workspace): Promise<void> {
  const session = sessionFor(workspace);
  const { handle } = session;
  if (!handle) return Promise.resolve();
  return inTurn(session, async () => {
    try {
      const scan = await readFolder(handle, session.entries);
      session.entries = scan.entries;
      session.unreadable = scan.unreadable;
      session.truncated = scan.truncated;
      if (session.status !== "ready") {
        // The tree starts closed, except around the open file
        const active = workspace.fileStore().getActiveFile();
        for (const dir of parents(active?.path ?? "")) session.open.add(dir);
      }
      session.status = "ready";
      session.scannedAt = Date.now();
      followFiles(workspace);
    } catch (e) {
      // The permission was taken back, or the folder was moved or deleted
      session.status = e instanceof DOMException && e.name === "NotAllowedError" ? "locked" : "missing";
    }
  });
}

/** Refreshes when the reader comes back to the tab, but not on every glance */
export function refreshOnReturn(workspace?: Workspace | null) {
  const session = folderOf(workspace);
  if (session?.status === "ready" && Date.now() - session.scannedAt > 2000) void refreshFolder(workspace!);
}

/** Loads the files in use into the workspace and drops the rest. Also called when tabs open and close. */
export function followFiles(workspace: Workspace) {
  const session = folderOf(workspace);
  if (session?.status !== "ready") return;
  const fs = workspace.fileStore();
  const keep = new Set([...fs.openFiles, workspace.sigmaStore().active_sigma_rule_file_id]);
  const next = followFolder(fs.files, session.entries, keep);
  if (next.length === fs.files.length && next.every((f, i) => f === fs.files[i])) return;
  const left = new Set(next.map((f) => f.id));
  // Tabs first: the editor looks up every open file
  fs.openFiles.filter((id) => !left.has(id)).forEach((id) => fs.closeFile(id));
  fs.files = next.map((f) => ({ ...f, active: f.id === fs.currentlyOpenFileId }));
}

/** Opens a file of the folder in a tab */
export function openEntry(workspace: Workspace, path: string) {
  const session = folderOf(workspace);
  const fs = workspace.fileStore();
  const loaded = fs.files.find((f) => f.path === path);
  const entry = session?.entries.get(path);
  for (const dir of parents(path)) session?.open.add(dir);
  if (loaded) return fs.openFile(loaded.id);
  if (entry?.type) fs.addFile({ name: stem(path), path, type: entry.type, content: entry.text, saved: entry.text });
}

// ── Saving ──────────────────────────────────────────────────────

const fileById = (workspace: Workspace, id: string): FileItem | undefined => workspace.fileStore().files.find((f) => f.id === id);

/** Writes to a file item in the store. Store functions replace the items, so it is looked up each time. */
function patchFile(workspace: Workspace, id: string, change: Partial<FileItem>) {
  const file = fileById(workspace, id);
  if (file) Object.assign(file, change);
}

async function writable(session: FolderSession): Promise<boolean> {
  if (!session.handle) return false;
  if (await hasPermission(session.handle, "readwrite", true)) return true;
  toast.error("Not saved", { description: "The browser needs your permission to change files in this folder." });
  return false;
}

function setEntry(session: FolderSession, path: string, entry: FolderEntry | null, gone?: string) {
  const entries = new Map(session.entries);
  if (gone) entries.delete(gone);
  if (entry) entries.set(path, entry);
  else entries.delete(path);
  session.entries = entries;
}

export type SaveResult = "saved" | "asked" | "failed";

/**
 * Saves one file. A file without a path is asked for one, and a file that
 * changed on disk since it was read is asked about first, unless `overwrite`.
 */
export async function saveFile(
  workspace: Workspace,
  fileId: string,
  { path, overwrite = false }: { path?: string; overwrite?: boolean } = {},
): Promise<SaveResult> {
  const session = folderOf(workspace);
  const file = fileById(workspace, fileId);
  if (!session || !file) return "failed";
  if (session.status !== "ready") {
    toast.error("Not saved", { description: "Reconnect the folder first. Your edits are kept in this browser." });
    return "failed";
  }
  const to = path ?? file.path;
  if (!to) {
    const active = fileById(workspace, workspace.sigmaStore().active_sigma_rule_file_id);
    pathRequest.value = { workspace, fileId, path: suggestPath(file, session.entries, active?.path), move: false };
    return "asked";
  }
  if (!(await writable(session))) return "failed";
  try {
    const result = await inTurn(session, async (): Promise<SaveResult> => {
      const now = fileById(workspace, fileId);
      if (!now) return "failed";
      const text = now.content;
      const disk = await readEntry(session.handle!, to);
      if (path && disk) throw new Error(`${path} already exists.`);
      if (!overwrite && !path && disk?.text !== now.saved && disk?.text !== text) {
        conflictRequest.value = { workspace, fileId, path: to, disk: disk?.text ?? null };
        return "asked";
      }
      const entry = await writeEntry(session.handle!, to, text, disk ?? session.entries.get(to));
      setEntry(session, to, entry);
      // Typing that went on during the write stays unsaved
      patchFile(workspace, fileId, { path: to, name: stem(to), saved: text });
      for (const dir of parents(to)) session.open.add(dir);
      return "saved";
    });
    if (result === "saved") followFiles(workspace);
    return result;
  } catch (e) {
    toast.error("Not saved", { description: message(e) });
    return "failed";
  }
}

export const unsavedFiles = (workspace?: Workspace | null) => (workspace?.folder ? workspace.fileStore().files.filter(isUnsaved) : []);

/** Saves every edited file that has a place on disk. New files, and files that need an answer, are named instead. */
export async function saveAll(workspace: Workspace) {
  const files = unsavedFiles(workspace);
  let saved = 0;
  let asked: FileItem | undefined;
  for (const f of files.filter((f) => f.path)) {
    const result = await saveFile(workspace, f.id);
    if (result === "saved") saved++;
    // One question at a time: the rest wait for the next Save all
    if (result !== "saved") {
      asked = f;
      break;
    }
  }
  if (!asked) {
    const fresh = files.find((f) => !f.path);
    if (fresh) await saveFile(workspace, fresh.id);
  }
  if (saved) toast.success(`Saved ${saved} file${saved === 1 ? "" : "s"}`);
}

/** Drops the edits and takes the text on disk */
export async function revertFile(workspace: Workspace, fileId: string) {
  const session = folderOf(workspace);
  const file = fileById(workspace, fileId);
  if (!session?.handle || !file?.path) return;
  const { path } = file;
  try {
    await inTurn(session, async () => {
      const disk = await readEntry(session.handle!, path);
      setEntry(session, path, disk);
      if (disk) patchFile(workspace, fileId, { content: disk.text, saved: disk.text });
      else workspace.fileStore().deleteFile(fileId);
    });
  } catch (e) {
    toast.error("The file did not load", { description: message(e) });
  }
}

/** Asks where a file should go. A file that is not open is moved all the same. */
export function askToMove(workspace: Workspace, path: string) {
  pathRequest.value = { workspace, fileId: workspace.fileStore().files.find((f) => f.path === path)?.id ?? "", path, move: true };
}

/** Moves or renames a file on disk. Unsaved edits stay unsaved. Returns what went wrong, if anything did. */
export async function moveFile(workspace: Workspace, from: string, to: string): Promise<string | undefined> {
  const session = folderOf(workspace);
  if (!session?.handle || from === to) return;
  if (!(await writable(session))) return "The browser needs your permission to change files in this folder.";
  try {
    await inTurn(session, async () => {
      const entry = await moveEntry(session.handle!, from, to);
      setEntry(session, to, entry, from);
      const file = workspace.fileStore().files.find((f) => f.path === from);
      if (file) patchFile(workspace, file.id, { path: to, name: stem(to) });
      await rekey(workspace.id, from, to).catch(() => {});
      for (const dir of parents(to)) session.open.add(dir);
    });
  } catch (e) {
    // Part of a move can have happened: look at the folder again
    void refreshFolder(workspace);
    return message(e);
  }
}

/** Deletes a file from disk, after the reader confirmed it */
export async function deleteFromDisk(workspace: Workspace, path: string) {
  const session = folderOf(workspace);
  if (!session?.handle || !(await writable(session))) return;
  try {
    await inTurn(session, async () => {
      const last = session.entries.get(path);
      await removeEntry(session.handle!, path);
      setEntry(session, path, null);
      const file = workspace.fileStore().files.find((f) => f.path === path);
      // The history hears of an open file's deletion from the store
      if (file) workspace.fileStore().deleteFile(file.id);
      else if (last?.type) await record(workspace.id, { id: path, path, name: stem(path), type: last.type }, last.text, "deleted");
    });
  } catch (e) {
    toast.error("Not deleted", { description: message(e) });
    void refreshFolder(workspace);
  }
}

/** Answer to pathRequest: the first save under this path, or the move to it. Returns what is wrong with it, if anything. */
export async function answerPath(input: string): Promise<string | undefined> {
  const request = pathRequest.value;
  if (!request) return;
  const checked = checkPath(input);
  if ("error" in checked) return checked.error;
  const session = folderOf(request.workspace);
  const taken = [...(session?.entries.keys() ?? [])].some((p) => p.toLowerCase() === checked.path.toLowerCase());
  if (taken && !(request.move && checked.path === request.path)) return `${checked.path} already exists.`;
  if (request.move) {
    const problem = await moveFile(request.workspace, request.path, checked.path);
    if (problem) return problem;
  } else if ((await saveFile(request.workspace, request.fileId, { path: checked.path })) !== "saved") return "The file was not saved.";
  pathRequest.value = null;
}
