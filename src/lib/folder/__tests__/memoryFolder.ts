/** A directory handle over a map, with the parts of the File System Access API that disk.ts uses */
export class MemoryFolder {
  kind = "directory" as const;
  files = new Map<string, { bytes: Uint8Array<ArrayBuffer>; modified: number }>();
  permission: { read: PermissionState; readwrite: PermissionState } = { read: "granted", readwrite: "granted" };
  reads = 0;
  clock = 1000;

  constructor(
    public name: string,
    files: Record<string, string | Uint8Array<ArrayBuffer>> = {},
  ) {
    for (const [path, content] of Object.entries(files)) this.put(path, content);
  }

  put(path: string, content: string | ArrayBuffer | Uint8Array<ArrayBuffer>) {
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : new Uint8Array(content);
    this.files.set(path, { bytes, modified: this.clock++ });
  }
  text(path: string) {
    const file = this.files.get(path);
    return file && new TextDecoder("utf-8", { ignoreBOM: true }).decode(file.bytes);
  }

  handle(prefix = "", name = this.name): FileSystemDirectoryHandle {
    // eslint-disable-next-line @typescript-eslint/no-this-alias
    const root = this;
    const missing = () => new DOMException("Not found", "NotFoundError");
    const fileHandle = (path: string) => ({
      kind: "file",
      name: path.slice(path.lastIndexOf("/") + 1),
      getFile: async () => {
        const f = root.files.get(path);
        if (!f) throw missing();
        return {
          size: f.bytes.length,
          lastModified: f.modified,
          arrayBuffer: async () => {
            root.reads++;
            return f.bytes.slice().buffer;
          },
        };
      },
      createWritable: async () => {
        if (root.permission.readwrite !== "granted") throw new DOMException("No", "NotAllowedError");
        let data: string | ArrayBuffer = "";
        return { write: async (d: string | ArrayBuffer) => void (data = d), abort: async () => {}, close: async () => root.put(path, data) };
      },
    });
    const dirs = () =>
      new Set(
        [...root.files.keys()].filter((p) => p.startsWith(prefix) && p.slice(prefix.length).includes("/")).map((p) => p.slice(prefix.length).split("/")[0]),
      );
    const permission = async ({ mode }: { mode: "read" | "readwrite" }) => root.permission[mode];
    return {
      kind: "directory",
      name,
      root,
      queryPermission: permission,
      requestPermission: permission,
      isSameEntry: async (other: { root?: unknown }) => other.root === root,
      async *values() {
        if (root.permission.read !== "granted") throw new DOMException("No", "NotAllowedError");
        for (const d of dirs()) yield root.handle(`${prefix}${d}/`, d);
        for (const p of Array.from(root.files.keys())) if (p.startsWith(prefix) && !p.slice(prefix.length).includes("/")) yield fileHandle(p);
      },
      getDirectoryHandle: async (d: string, o?: { create?: boolean }) => {
        if (!dirs().has(d) && !o?.create) throw missing();
        return root.handle(`${prefix}${d}/`, d);
      },
      getFileHandle: async (f: string, o?: { create?: boolean }) => {
        if (!root.files.has(prefix + f)) {
          if (!o?.create) throw missing();
          root.put(prefix + f, "");
        }
        return fileHandle(prefix + f);
      },
      removeEntry: async (f: string) => {
        if (!root.files.delete(prefix + f)) throw missing();
      },
    } as unknown as FileSystemDirectoryHandle;
  }
}
