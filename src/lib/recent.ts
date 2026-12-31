/** Files somebody had open, the latest first. A folder's files get new ids after a reload, so their path counts */
import type { FileItem } from "@/types/types";

export interface RecentFile {
  id: string;
  name: string;
  path?: string;
}
const same = (a: RecentFile, b: RecentFile) => (a.path || b.path ? a.path === b.path : a.id === b.id);

export function remember(list: RecentFile[], { id, name, path }: RecentFile, most = 15): RecentFile[] {
  const file = path ? { id, name, path } : { id, name };
  return [file, ...list.filter((f) => !same(f, file))].slice(0, most);
}

/** Those that can still be opened, under the name and id they have now */
export function reachable(list: RecentFile[], files: FileItem[], paths?: ReadonlyMap<string, unknown>): RecentFile[] {
  return list.flatMap((r) => {
    const file = files.find((f) => same(r, f));
    if (file) return [{ id: file.id, name: file.name, path: file.path }];
    return r.path && paths?.has(r.path) ? [r] : [];
  });
}
