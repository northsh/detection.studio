/**
 * A folder of rules on the reader's computer, without the disk: which files
 * are Sigma, how the workspace's open files follow the folder, and the rows
 * of the file tree. Everything here is pure and unit tested.
 */
import { parseRules } from "@/lib/lab/rules";
import { VM_IMAGE } from "@/lib/lab/files";
import type { FileItem, FileType } from "@/types/types";

/** A YAML file in the folder, as it is on disk */
export interface FolderEntry {
  /** From the folder's root, with forward slashes: "rules/windows/lsass.yml" */
  path: string;
  /** null for YAML that is not Sigma, such as a CI workflow */
  type: FileType | null;
  title?: string;
  /** The text with \n line ends */
  text: string;
  modified: number;
  size: number;
  /** Written back as they were found */
  crlf: boolean;
  bom: boolean;
}
export type Entries = ReadonlyMap<string, FolderEntry>;

export const baseName = (path: string) => path.slice(path.lastIndexOf("/") + 1);
export const dirName = (path: string) => path.slice(0, Math.max(0, path.lastIndexOf("/")));
/** File names are shown without their extension, as in any workspace */
export const stem = (path: string) => baseName(path).replace(/\.ya?ml$/i, "");

/** The kind of a file from its top-level keys, so a rule that does not parse is still listed */
export function fileTypeOf(text: string): FileType | null {
  const has = (key: string) => new RegExp(`^${key}:`, "m").test(text);
  if (has("correlation")) return "correlation";
  if (has("detection")) return "sigma";
  if (has("filter")) return "filter";
  if (has("transformations") || has("postprocessing") || has("finalizers")) return "pipeline";
  if (has("steps") && has("title") && /^\s+expect:\s*(fire|silent)\b/m.test(text)) return "test";
  if (new RegExp(`^image:\\s*["']?${VM_IMAGE.replace(/\./g, "\\.")}`, "m").test(text)) return "vm";
  return null;
}

const scalar = (value: string) =>
  value
    .trim()
    .replace(/^(["'])(.*)\1$/, "$2")
    .trim();

export function titleOf(text: string): string | undefined {
  const title = /^(?:title|name):[ \t]*(.+)$/m.exec(text)?.[1];
  return title ? scalar(title) || undefined : undefined;
}

/** Bytes of a file as text, or null when it is not UTF-8 (writing it back would damage it) */
export function decodeFile(bytes: ArrayBuffer): Pick<FolderEntry, "text" | "crlf" | "bom"> | null {
  let raw: string;
  try {
    raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
  const bom = raw.startsWith("\uFEFF");
  if (bom) raw = raw.slice(1);
  return { text: raw.replace(/\r\n?/g, "\n"), crlf: /\r\n/.test(raw), bom };
}

export function encodeFile(text: string, like?: { crlf: boolean; bom: boolean }): string {
  return (like?.bom ? "\uFEFF" : "") + (like?.crlf ? text.replace(/\n/g, "\r\n") : text);
}

// ── Following the folder ────────────────────────────────────────

/** Edited since it was last read from or written to the folder. A file that was never saved counts. */
export const isUnsaved = (f: FileItem) => f.content !== f.saved;

/** Unsaved, and somebody else changed (or deleted) the file on disk since it was read */
export function isConflict(f: FileItem, entries: Entries): boolean {
  return !!f.path && isUnsaved(f) && entries.get(f.path)?.text !== f.saved;
}

/** Ids and names of the rules a text defines, which correlation rules refer to */
function namesIn(text: string): string[] {
  return [...text.matchAll(/^(?:id|name):[ \t]*(.+)$/gm)].map((m) => scalar(m[1]));
}

/** Finds rule files by the id or name of a rule in them */
export function ruleIndex(files: Iterable<{ path: string; type: FileType | null; text: string }>): Map<string, string> {
  const index = new Map<string, string>();
  for (const f of files) if (f.type === "sigma" || f.type === "correlation") for (const name of namesIn(f.text)) if (!index.has(name)) index.set(name, f.path);
  return index;
}

/** Paths of the rule files a correlation counts, with those that the counted ones count */
export function countedPaths(path: string, text: string, index: ReadonlyMap<string, string>, textOf: (path: string) => string | undefined): string[] {
  const found = new Set<string>();
  const queue = [text];
  while (queue.length) {
    let refs: string[];
    try {
      refs = parseRules(queue.pop()!).flatMap((r) => r.correlation?.rules ?? []);
    } catch {
      continue; // half-typed YAML
    }
    for (const ref of refs) {
      const at = index.get(ref);
      if (!at || at === path || found.has(at)) continue;
      found.add(at);
      queue.push(textOf(at) ?? "");
    }
  }
  return [...found];
}

/**
 * The workspace's files after a look at the folder. The workspace holds only
 * what is in use: files in tabs (`keep`), unsaved edits, every filter and
 * pipeline, and the rules a correlation counts. A file without edits takes the
 * text on disk. Edits are never dropped: a file deleted from disk keeps them
 * and becomes unsaved.
 */
export function followFolder(files: FileItem[], entries: Entries, keep: ReadonlySet<string>, newId: () => string = () => crypto.randomUUID()): FileItem[] {
  const out: FileItem[] = [];
  const spare: FileItem[] = [];
  for (const f of files) {
    if (!f.path) {
      out.push(f);
      continue;
    }
    const entry = entries.get(f.path);
    const unsaved = isUnsaved(f);
    let next = f;
    if (!entry) {
      if (!unsaved) continue;
      next = { ...f, saved: undefined };
    } else if (entry.text !== f.saved && (!unsaved || entry.text === f.content)) {
      next = { ...f, content: entry.text, saved: entry.text, type: entry.type ?? f.type };
    }
    if (keep.has(f.id) || isUnsaved(next) || next.type === "pipeline" || next.type === "filter") out.push(next);
    else spare.push(next);
  }

  const have = new Set(out.map((f) => f.path));
  const add = (path: string) => {
    const entry = entries.get(path);
    if (have.has(path) || !entry?.type) return;
    have.add(path);
    const known = spare.find((f) => f.path === path);
    // A folder can hold a pipeline for each SIEM, so one applies once it is turned on.
    // Filters name the rules they belong to, so they apply from the start.
    out.push(
      known ?? {
        id: newId(),
        name: stem(path),
        path,
        type: entry.type,
        content: entry.text,
        saved: entry.text,
        ...(entry.type === "pipeline" && { off: true }),
      },
    );
  };
  for (const e of entries.values()) if (e.type === "pipeline" || e.type === "filter") add(e.path);

  const correlations = out.filter((f) => f.type === "correlation");
  if (correlations.length) {
    const index = ruleIndex(entries.values());
    for (const c of correlations) countedPaths(c.path ?? "", c.content, index, (p) => entries.get(p)?.text).forEach(add);
  }
  return out;
}

// ── Paths ───────────────────────────────────────────────────────

/** A path typed by a person, tidied, or why it cannot be used */
export function checkPath(input: string): { path: string } | { error: string } {
  const parts = input
    .trim()
    .replace(/\\/g, "/")
    .split("/")
    .map((p) => p.trim());
  if (parts.some((p) => !p)) return { error: "Enter a file name, with folders separated by a single slash." };
  if (parts.some((p) => p.startsWith("."))) return { error: "Names that start with a dot are hidden, so the Studio would not list the file." };
  // eslint-disable-next-line no-control-regex
  if (parts.some((p) => /[<>:"|?*\x00-\x1f]/.test(p) || p.endsWith("."))) return { error: 'A name cannot hold < > : " | ? * or end with a dot.' };
  const path = parts.join("/");
  return { path: /\.ya?ml$/i.test(path) ? path : `${path}.yml` };
}

const DEFAULT_DIRS: Record<FileType, string> = { sigma: "rules", correlation: "rules", pipeline: "pipelines", filter: "filters", test: "tests", vm: "vms" };

/** Where a new file would go: beside the open rule, or where the folder keeps most files of its kind */
export function suggestPath(file: Pick<FileItem, "name" | "type" | "content">, entries: Entries, beside?: string): string {
  const same = [...entries.values()].filter((e) => e.type === file.type);
  let dir = DEFAULT_DIRS[file.type];
  if (beside && entries.get(beside)?.type === file.type) dir = dirName(beside);
  else if (same.length) {
    const counts = new Map<string, number>();
    for (const e of same) counts.set(dirName(e.path), (counts.get(dirName(e.path)) ?? 0) + 1);
    dir = [...counts].sort((a, b) => b[1] - a[1])[0][0];
  }
  // A template's name says nothing, so a new rule is named after its title
  const slug = (s: string) =>
    s
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 70);
  const name = (file.name.startsWith("new_") && slug(titleOf(file.content) ?? "")) || slug(file.name) || "new_file";
  const at = (n: string) => (dir ? `${dir}/${n}.yml` : `${n}.yml`);
  // Case-insensitive, as on macOS and Windows
  const taken = new Set([...entries.keys()].map((p) => p.toLowerCase()));
  let path = at(name);
  for (let n = 2; taken.has(path.toLowerCase()); n++) path = at(`${name}_${n}`);
  return path;
}

// ── The tree ────────────────────────────────────────────────────

export type TreeRow =
  | { kind: "dir"; path: string; name: string; depth: number; open: boolean; count: number }
  | { kind: "file"; path: string; name: string; depth: number; type: FileType };

interface Dir {
  dirs: Map<string, Dir>;
  files: FolderEntry[];
  count: number;
}

const byName = new Intl.Collator("en", { numeric: true, sensitivity: "base" }).compare;

/** Visible rows, folders before files. With a query, only matching files, with their folders open. */
export function treeRows(entries: Iterable<FolderEntry>, open: ReadonlySet<string>, query = ""): TreeRow[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const root: Dir = { dirs: new Map(), files: [], count: 0 };
  for (const e of entries) {
    if (!e.type) continue;
    if (words.length) {
      const text = `${e.path} ${e.title ?? ""}`.toLowerCase();
      if (!words.every((w) => text.includes(w))) continue;
    }
    let dir = root;
    for (const part of e.path.split("/").slice(0, -1)) {
      dir.count++;
      if (!dir.dirs.has(part)) dir.dirs.set(part, { dirs: new Map(), files: [], count: 0 });
      dir = dir.dirs.get(part)!;
    }
    dir.count++;
    dir.files.push(e);
  }
  const rows: TreeRow[] = [];
  const walk = (dir: Dir, prefix: string, depth: number) => {
    for (const [name, child] of [...dir.dirs].sort((a, b) => byName(a[0], b[0]))) {
      const path = prefix ? `${prefix}/${name}` : name;
      const isOpen = !!words.length || open.has(path);
      rows.push({ kind: "dir", path, name, depth, open: isOpen, count: child.count });
      if (isOpen) walk(child, path, depth + 1);
    }
    for (const f of dir.files.sort((a, b) => byName(a.path, b.path))) rows.push({ kind: "file", path: f.path, name: stem(f.path), depth, type: f.type! });
  };
  walk(root, "", 0);
  return rows;
}

/** The folders above a path, outermost first */
export function parents(path: string): string[] {
  const parts = path.split("/").slice(0, -1);
  return parts.map((_, i) => parts.slice(0, i + 1).join("/"));
}
