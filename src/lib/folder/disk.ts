/**
 * Reading and writing a folder through the browser's File System Access API
 * (Chrome and Edge). Handles are kept in IndexedDB, so a folder can be opened
 * again after a reload without choosing it a second time.
 */
import { decodeFile, encodeFile, fileTypeOf, titleOf, type Entries, type FolderEntry } from "./files";

type Mode = "read" | "readwrite";

/** The parts of the API that TypeScript's DOM types leave out */
interface PermissionHandle {
  queryPermission?(options: { mode: Mode }): Promise<PermissionState>;
  requestPermission?(options: { mode: Mode }): Promise<PermissionState>;
}
type Picker = (options: { id: string; mode: Mode }) => Promise<FileSystemDirectoryHandle>;

const picker = () => (globalThis as { showDirectoryPicker?: Picker }).showDirectoryPicker;
export const canOpenFolders = () => !!picker();

/** The folder the reader chooses, or null when they close the picker. Asks to read; writing is asked for on the first save. */
export async function pickFolder(): Promise<FileSystemDirectoryHandle | null> {
  try {
    return await picker()!({ id: "sigma-rules", mode: "read" });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") return null;
    throw e;
  }
}

/** Whether the browser lets us use the folder. `ask` shows its prompt, which needs a click or a key press just before. */
export async function hasPermission(dir: FileSystemDirectoryHandle, mode: Mode, ask: boolean): Promise<boolean> {
  const handle = dir as PermissionHandle;
  if (!handle.queryPermission) return true;
  if ((await handle.queryPermission({ mode })) === "granted") return true;
  return ask && (await handle.requestPermission!({ mode })) === "granted";
}

// ── Reading ─────────────────────────────────────────────────────

/** Folders that hold other people's YAML */
const SKIP = new Set(["node_modules", "venv", "__pycache__"]);
export const MAX_FILES = 20_000;
const MAX_BYTES = 1024 * 1024;

const isMissing = (e: unknown) => e instanceof DOMException && (e.name === "NotFoundError" || e.name === "TypeMismatchError");

export interface Scan {
  entries: Map<string, FolderEntry>;
  /** YAML files that were not read: too large, or not UTF-8 */
  unreadable: string[];
  /** The folder holds more than MAX_FILES YAML files, and the rest were left out */
  truncated: boolean;
}

async function toEntry(path: string, file: File): Promise<FolderEntry | null> {
  if (file.size > MAX_BYTES) return null;
  const decoded = decodeFile(await file.arrayBuffer());
  if (!decoded) return null;
  return { path, type: fileTypeOf(decoded.text), title: titleOf(decoded.text), modified: file.lastModified, size: file.size, ...decoded };
}

/** Every YAML file in the folder. Files with the time and size they had in `before` are not read again. */
export async function readFolder(root: FileSystemDirectoryHandle, before: Entries = new Map()): Promise<Scan> {
  const found: [string, FileSystemFileHandle][] = [];
  let truncated = false;
  const dirs: [string, FileSystemDirectoryHandle][] = [["", root]];
  while (dirs.length && !truncated) {
    const [prefix, dir] = dirs.pop()!;
    for await (const handle of dir.values()) {
      if (handle.name.startsWith(".") || SKIP.has(handle.name)) continue;
      const path = prefix + handle.name;
      if (handle.kind === "directory") dirs.push([`${path}/`, handle as FileSystemDirectoryHandle]);
      else if (/\.ya?ml$/i.test(handle.name)) {
        if (found.length === MAX_FILES) {
          truncated = true;
          break;
        }
        found.push([path, handle as FileSystemFileHandle]);
      }
    }
  }

  const entries = new Map<string, FolderEntry>();
  const unreadable: string[] = [];
  let next = 0;
  async function worker() {
    while (next < found.length) {
      const [path, handle] = found[next++];
      try {
        const file = await handle.getFile();
        const old = before.get(path);
        const entry = old && old.modified === file.lastModified && old.size === file.size ? old : await toEntry(path, file);
        if (entry) entries.set(path, entry);
        else unreadable.push(path);
      } catch (e) {
        // Deleted between the listing and the read
        if (!isMissing(e)) unreadable.push(path);
      }
    }
  }
  await Promise.all(Array.from({ length: 32 }, worker));
  return { entries, unreadable, truncated };
}

async function parentOf(root: FileSystemDirectoryHandle, path: string, create = false): Promise<FileSystemDirectoryHandle> {
  let dir = root;
  for (const part of path.split("/").slice(0, -1)) dir = await dir.getDirectoryHandle(part, { create });
  return dir;
}
const nameOf = (path: string) => path.slice(path.lastIndexOf("/") + 1);

async function fileAt(root: FileSystemDirectoryHandle, path: string): Promise<File | null> {
  try {
    return await (await (await parentOf(root, path)).getFileHandle(nameOf(path))).getFile();
  } catch (e) {
    if (isMissing(e)) return null;
    throw e;
  }
}

/** The file as it is on disk now, or null when there is none */
export async function readEntry(root: FileSystemDirectoryHandle, path: string): Promise<FolderEntry | null> {
  const file = await fileAt(root, path);
  if (!file) return null;
  const entry = await toEntry(path, file);
  if (!entry) throw new Error(`${path} is larger than 1 MB or is not UTF-8 text.`);
  return entry;
}

// ── Writing ─────────────────────────────────────────────────────

async function writeBytes(root: FileSystemDirectoryHandle, path: string, data: string | ArrayBuffer) {
  const handle = await (await parentOf(root, path, true)).getFileHandle(nameOf(path), { create: true });
  // The browser writes to a temporary file and swaps it in on close, so a failure leaves the old text
  const out = await handle.createWritable();
  try {
    await out.write(data);
  } catch (e) {
    await out.abort();
    throw e;
  }
  await out.close();
}

/** Writes a file with the line ends and byte order mark it had, and returns it as read back */
export async function writeEntry(root: FileSystemDirectoryHandle, path: string, text: string, like?: FolderEntry): Promise<FolderEntry> {
  await writeBytes(root, path, encodeFile(text, like));
  return (await readEntry(root, path))!;
}

export async function removeEntry(root: FileSystemDirectoryHandle, path: string) {
  await (await parentOf(root, path)).removeEntry(nameOf(path));
}

/** Copies the file to its new place, then removes the old one. An existing file is never replaced. */
export async function moveEntry(root: FileSystemDirectoryHandle, from: string, to: string): Promise<FolderEntry> {
  const file = await fileAt(root, from);
  if (!file) throw new Error(`${from} is no longer in the folder.`);
  if (await fileAt(root, to)) throw new Error(`${to} already exists.`);
  await writeBytes(root, to, await file.arrayBuffer());
  const moved = (await readEntry(root, to))!;
  await removeEntry(root, from);
  return moved;
}

// ── Handles kept between visits ─────────────────────────────────

function store<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("detection-studio", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("folders");
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      const tx = db.transaction("folders", mode);
      const request = run(tx.objectStore("folders"));
      tx.oncomplete = () => {
        db.close();
        resolve(request.result);
      };
      tx.onerror = tx.onabort = () => {
        db.close();
        reject(tx.error);
      };
    };
  });
}

export const saveHandle = (workspace: string, handle: FileSystemDirectoryHandle) => store("readwrite", (s) => s.put(handle, workspace));
export const loadHandle = (workspace: string): Promise<FileSystemDirectoryHandle | undefined> => store("readonly", (s) => s.get(workspace));
export async function forgetHandle(workspace: string) {
  if (typeof indexedDB !== "undefined") await store("readwrite", (s) => s.delete(workspace));
}
