/**
 * Local file history. The Studio's files are watched (useFileHistory), and
 * their texts are kept in this browser, so an edit or a deletion can be taken
 * back days later. Nothing leaves the computer.
 */
import { ref } from "vue";
import type { FileItem } from "@/types/types";
import { browserDb, memoryDb, type HistoryDb } from "./db";
import { KEEP_DAYS, place, toForget, type NewVersion, type Reason, type Version } from "./versions";

const OFF_KEY = "history-off";
const readOff = () => {
  try {
    return localStorage.getItem(OFF_KEY) !== null;
  } catch {
    return false;
  }
};
/** Kept unless the reader turned it off in Settings */
export const historyOn = ref(true);
if (typeof localStorage !== "undefined") historyOn.value = !readOff();
export function setHistory(on: boolean) {
  historyOn.value = on;
  try {
    if (on) localStorage.removeItem(OFF_KEY);
    else localStorage.setItem(OFF_KEY, "1");
  } catch {
    // Private windows may refuse
  }
}

/** Goes up with every change, so what is on screen can be read again */
export const historyRevision = ref(0);
/** False where the browser has no database: versions last until the tab closes */
export const historyLasts = ref(true);

let opened: Promise<HistoryDb> | undefined;
const db = () =>
  (opened ??= browserDb().catch((e) => {
    console.warn("File history lasts until the tab closes:", e);
    historyLasts.value = false;
    return memoryDb();
  }));
/** For tests */
export const useDb = (next: HistoryDb) => (opened = Promise.resolve(next));

/** One at a time: a version is placed by what the one before it left */
let queue: Promise<unknown> = Promise.resolve();
function inTurn<T>(run: (db: HistoryDb) => Promise<T>): Promise<T> {
  const result = queue.then(async () => run(await db()));
  queue = result.catch(() => {});
  return result;
}
const changed = <T>(result: T) => (historyRevision.value++, result);

const newestFirst = (list: Version[]) => list.sort((a, b) => b.at - a.at || b.id - a.id);

/** What a file is known by. Files of a folder get a new id each time they are opened, so their path counts */
export const keyOf = (file: Pick<FileItem, "id" | "path">) => file.path ?? file.id;

export function record(workspace: string, file: Pick<FileItem, "id" | "path" | "name" | "type">, text: string, reason: Reason, at = Date.now()): Promise<void> {
  if (!historyOn.value) return Promise.resolve();
  const next: NewVersion = { workspace, file: keyOf(file), name: file.name, type: file.type, text, reason, at };
  return inTurn(async (db) => {
    const versions = newestFirst(await db.ofFile(workspace, next.file));
    // An empty file says nothing until it held something
    if (!versions.length && !text.trim()) return;
    const placed = place(versions[0], next);
    if (!placed) return;
    const id = await db.put(placed);
    const forget = toForget([{ ...placed, id }, ...versions.filter((v) => v.id !== id)], at);
    if (forget.length) await db.remove(forget);
    changed(undefined);
  }).catch((e) => console.warn("A version of the file was not kept:", e));
}

export const versionsOf = (workspace: string, file: string) => inTurn(async (db) => newestFirst(await db.ofFile(workspace, file)));

/** The file moved, or came back under a new id */
export const rekey = (workspace: string, from: string, to: string): Promise<void> =>
  inTurn(async (db) => {
    if (from === to) return;
    const versions = await db.ofFile(workspace, from);
    for (const v of versions) await db.put({ ...v, file: to });
    if (versions.length) changed(undefined);
  });

export const nameVersion = (version: Version, label: string) =>
  inTurn(async (db) => {
    const { label: _, ...rest } = version;
    await db.put(label.trim() ? { ...rest, label: label.trim() } : rest);
    changed(undefined);
  });

/** The last text of each deleted file, the latest deletion first */
export const deletedFiles = (workspace: string) =>
  inTurn(async (db) => {
    const last = new Map<string, Version>();
    for (const v of newestFirst(await db.ofWorkspace(workspace))) if (!last.has(v.file)) last.set(v.file, v);
    return [...last.values()].filter((v) => v.reason === "deleted" && v.text.trim());
  });

const forget = (which: (v: Version, now: number) => boolean) => async (db: HistoryDb) => {
  const now = Date.now();
  const ids = (await db.all()).filter((v) => which(v, now)).map((v) => v.id);
  if (ids.length) changed(await db.remove(ids));
};
export const forgetWorkspace = (workspace: string) =>
  typeof indexedDB === "undefined" && !opened ? Promise.resolve() : inTurn(forget((v) => v.workspace === workspace));
/** Drops what is past its time in files that are not edited any more */
export const sweep = () => inTurn(forget((v, now) => !v.label && now - v.at > KEEP_DAYS * 864e5));
export const forgetAll = () => inTurn(async (db) => changed(await db.clear()));
export const historySize = () =>
  inTurn(async (db) => {
    const all = await db.all();
    return { versions: all.length, bytes: all.reduce((sum, v) => sum + v.text.length, 0) };
  });
