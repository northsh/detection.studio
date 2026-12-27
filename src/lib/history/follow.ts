/** Turns the changes of a workspace's files into versions. Knows nothing of Vue, so it can be tested with a clock */
import type { FileItem } from "@/types/types";
import { keyOf, record, rekey } from "./history";
import { cutsText, type Reason } from "./versions";

/** A pause this long ends a burst of typing */
export const PAUSE = 3000;

type Seen = Pick<FileItem, "id" | "path" | "name" | "type" | "saved"> & { text: string };
const see = (f: FileItem): Seen => ({ id: f.id, path: f.path, name: f.name, type: f.type, saved: f.saved, text: f.content });

export function followFiles(workspace: string, first: FileItem[], write = record, move = rekey) {
  let seen = new Map(first.map((f) => [f.id, see(f)]));
  const typing = new Map<string, ReturnType<typeof setTimeout>>();
  /** The next change to these files is a restore */
  const restoring = new Set<string>();

  function flush(id: string) {
    const file = seen.get(id);
    if (!typing.has(id)) return;
    clearTimeout(typing.get(id));
    typing.delete(id);
    if (file) void write(workspace, file, file.text, "edit");
  }

  return {
    update(files: FileItem[]) {
      const next = new Map<string, Seen>();
      for (const f of files) {
        const now = see(f);
        const old = seen.get(f.id);
        next.set(f.id, now);
        if (!old) continue;
        if (keyOf(old) !== keyOf(now)) void move(workspace, keyOf(old), keyOf(now));

        if (old.text !== now.text) {
          const reason: Reason = restoring.delete(f.id) ? "restored" : now.saved !== old.saved && now.saved === now.text ? "disk" : "edit";
          const midway = typing.has(f.id);
          if (!midway) void write(workspace, now, old.text, "before");
          else if (reason !== "edit" || cutsText(old.text, now.text)) void write(workspace, now, old.text, "edit");
          clearTimeout(typing.get(f.id));
          typing.delete(f.id);
          if (reason !== "edit") void write(workspace, now, now.text, reason);
          else
            typing.set(
              f.id,
              setTimeout(() => flush(f.id), PAUSE),
            );
        } else if (now.saved !== old.saved && now.saved === now.text) {
          clearTimeout(typing.get(f.id));
          typing.delete(f.id);
          void write(workspace, now, now.text, "saved");
        }
      }
      // A file that left (a closed tab of a folder) ends its burst with what it held
      for (const id of typing.keys()) if (!next.has(id)) flush(id);
      seen = next;
    },
    /** Called just before the file is deleted */
    deleting(file: FileItem) {
      clearTimeout(typing.get(file.id));
      typing.delete(file.id);
      void write(workspace, file, file.content, "deleted");
    },
    restoring: (id: string) => void restoring.add(id),
    flush: () => typing.forEach((_, id) => flush(id)),
  };
}
