/** Where versions are kept: IndexedDB, in a database of its own. Memory stands in where the browser has none */
import type { Version } from "./versions";

export interface HistoryDb {
  ofFile(workspace: string, file: string): Promise<Version[]>;
  ofWorkspace(workspace: string): Promise<Version[]>;
  all(): Promise<Version[]>;
  /** Adds a version, or replaces the one with the same id. Returns the id */
  put(version: Omit<Version, "id"> & { id?: number }): Promise<number>;
  remove(ids: number[]): Promise<void>;
  clear(): Promise<void>;
}

export function memoryDb(): HistoryDb {
  const rows = new Map<number, Version>();
  let last = 0;
  const where = async (test: (v: Version) => boolean) => [...rows.values()].filter(test).map((v) => ({ ...v }));
  return {
    ofFile: (workspace, file) => where((v) => v.workspace === workspace && v.file === file),
    ofWorkspace: (workspace) => where((v) => v.workspace === workspace),
    all: () => where(() => true),
    async put(version) {
      const id = version.id ?? ++last;
      rows.set(id, { ...version, id });
      return id;
    },
    async remove(ids) {
      ids.forEach((id) => rows.delete(id));
    },
    async clear() {
      rows.clear();
    },
  };
}

const STORE = "versions";
const done = <T>(request: IDBRequest<T>) =>
  new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

export async function browserDb(): Promise<HistoryDb> {
  const opening = indexedDB.open("detection-studio-history", 1);
  opening.onupgradeneeded = () => {
    const store = opening.result.createObjectStore(STORE, { keyPath: "id", autoIncrement: true });
    store.createIndex("file", ["workspace", "file"]);
    store.createIndex("workspace", "workspace");
  };
  const db = await done(opening);
  // A newer version of the site in another tab may need to change the database
  db.onversionchange = () => db.close();
  const read = () => db.transaction(STORE).objectStore(STORE);
  const write = async (run: (s: IDBObjectStore) => void) => {
    const tx = db.transaction(STORE, "readwrite");
    run(tx.objectStore(STORE));
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = tx.onabort = () => reject(tx.error);
    });
  };
  return {
    ofFile: (workspace, file) => done(read().index("file").getAll([workspace, file])),
    ofWorkspace: (workspace) => done(read().index("workspace").getAll(workspace)),
    all: () => done(read().getAll()),
    async put(version) {
      let request!: IDBRequest<IDBValidKey>;
      await write((s) => (request = s.put(version)));
      return Number(request.result);
    },
    remove: (ids) => write((s) => ids.forEach((id) => s.delete(id))),
    clear: () => write((s) => s.clear()),
  };
}
