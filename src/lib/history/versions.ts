/** What counts as a version of a file, which ones are kept, and how two of them differ */
import type { FileType } from "@/types/types";

/**
 * before: the text when an editing session began. edit: typing that paused.
 * saved: written to a folder. disk: the folder's text replaced the editor's.
 * restored: an earlier version was brought back. deleted: the last text of a file that was deleted.
 */
export type Reason = "before" | "edit" | "saved" | "disk" | "restored" | "deleted";

export interface Version {
  id: number;
  workspace: string;
  /** The path of a file in a folder, else the id of the file */
  file: string;
  name: string;
  type: FileType;
  text: string;
  reason: Reason;
  /** When the text came to be, and when its burst of typing started */
  at: number;
  started: number;
  /** A name the reader gave it. Named versions are not thinned out */
  label?: string;
}
export type NewVersion = Omit<Version, "id" | "started">;

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
export const KEEP_DAYS = 90;
export const MAX_PER_FILE = 100;

const lines = (text: string) => text.split("\n").length;
/** Whether an edit took away enough that the text before it is worth a version of its own */
export const cutsText = (before: string, after: string) => lines(before) - lines(after) >= 4 || (before.length > 80 && after.length < before.length / 2);

/**
 * What to do with a text, given the newest version of the file: nothing, a
 * new version, or the newest one brought up to date (two minutes of typing are one version).
 */
export function place(latest: Version | undefined, next: NewVersion): Version | Omit<Version, "id"> | null {
  const fresh = { ...next, started: next.at };
  if (!latest) return fresh;
  if (latest.text === next.text) {
    // The same text says more once it was saved, or when it is the last of a deleted file
    const says = next.reason === "saved" || next.reason === "deleted" || (latest.reason === "deleted" && next.reason === "restored");
    return says && latest.reason !== next.reason ? { ...latest, reason: next.reason, name: next.name, at: next.at } : null;
  }
  const typing = next.reason === "edit" && latest.reason === "edit" && !latest.label;
  if (typing && next.at - latest.started < 2 * MINUTE && !cutsText(latest.text, next.text)) return { ...latest, ...next, label: latest.label };
  return fresh;
}

/** Versions to drop from one file's history: all are kept for a day, then one an hour, then one a day */
export function toForget(versions: Version[], now: number): number[] {
  const newest = [...versions].sort((a, b) => b.at - a.at || b.id - a.id);
  const slots = new Set<string>();
  let kept = 0;
  return newest.flatMap((v, i) => {
    if (v.label) return [];
    const age = now - v.at;
    const slot = age < DAY ? `v${v.id}` : age < 7 * DAY ? `h${Math.floor(v.at / HOUR)}` : `d${Math.floor(v.at / DAY)}`;
    if (age > KEEP_DAYS * DAY || (i > 0 && slots.has(slot)) || kept >= MAX_PER_FILE) return [v.id];
    slots.add(slot);
    kept++;
    return [];
  });
}

// ── Differences ─────────────────────────────────────────────────
export interface DiffLine {
  kind: "same" | "add" | "del";
  text: string;
  /** Line numbers on each side */
  old?: number;
  new?: number;
}
/** Above this many comparisons the changed part is shown as one block */
const MAX_CELLS = 4_000_000;

/** Line by line, by the longest run of lines both texts share */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = before.split("\n");
  const b = after.split("\n");
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const n = a.length - head - tail;
  const m = b.length - head - tail;

  const out: DiffLine[] = [];
  const same = (i: number, j: number) => out.push({ kind: "same", text: a[i], old: i + 1, new: j + 1 });
  const del = (i: number) => out.push({ kind: "del", text: a[i], old: i + 1 });
  const add = (j: number) => out.push({ kind: "add", text: b[j], new: j + 1 });
  for (let i = 0; i < head; i++) same(i, i);

  let i = 0;
  let j = 0;
  if (n * m <= MAX_CELLS) {
    // shared[i][j]: the most lines a[i..] and b[j..] have in common
    const w = m + 1;
    const shared = new Uint32Array((n + 1) * w);
    for (let x = n - 1; x >= 0; x--)
      for (let y = m - 1; y >= 0; y--)
        shared[x * w + y] = a[head + x] === b[head + y] ? shared[(x + 1) * w + y + 1] + 1 : Math.max(shared[(x + 1) * w + y], shared[x * w + y + 1]);
    while (i < n && j < m) {
      if (a[head + i] === b[head + j]) same(head + i++, head + j++);
      else if (shared[(i + 1) * w + j] >= shared[i * w + j + 1]) del(head + i++);
      else add(head + j++);
    }
  }
  while (i < n) del(head + i++);
  while (j < m) add(head + j++);
  for (let t = tail; t > 0; t--) same(a.length - t, b.length - t);
  return out;
}

export function countChanges(diff: DiffLine[]) {
  let added = 0;
  let removed = 0;
  for (const { kind } of diff) {
    if (kind === "add") added++;
    else if (kind === "del") removed++;
  }
  return { added, removed };
}

export type Hunk = { lines: DiffLine[] } | { hidden: DiffLine[] };
/** The changes with some lines around them. Longer unchanged stretches are folded */
export function toHunks(diff: DiffLine[], around = 3): Hunk[] {
  const near = new Uint8Array(diff.length);
  diff.forEach((line, i) => {
    if (line.kind !== "same") near.fill(1, Math.max(0, i - around), i + around + 1);
  });
  const hunks: Hunk[] = [];
  for (let i = 0; i < diff.length;) {
    let end = i;
    while (end < diff.length && near[end] === near[i]) end++;
    const part = diff.slice(i, end);
    // Folding one or two lines saves nothing
    hunks.push(near[i] || part.length < 3 ? { lines: part } : { hidden: part });
    i = end;
  }
  return hunks;
}
