import { afterEach, beforeEach, describe, expect, it, jest } from "bun:test";
import type { FileItem } from "@/types/types";
import { memoryDb } from "../db";
import { followFiles, PAUSE } from "../follow";
import { deletedFiles, forgetWorkspace, historyOn, nameVersion, record, rekey, useDb, versionsOf } from "../history";
import { countChanges, diffLines, place, toForget, toHunks, type Version } from "../versions";

const file = (over: Partial<FileItem> = {}): FileItem => ({ id: "f1", name: "rule", type: "sigma", content: "a", ...over });
const version = (over: Partial<Version> = {}): Version => ({
  id: 1,
  workspace: "w",
  file: "f1",
  name: "rule",
  type: "sigma",
  text: "a",
  reason: "edit",
  at: 0,
  started: 0,
  ...over,
});
const DAY = 864e5;
const told = async (key = "f1") => (await versionsOf("w", key)).map((v) => [v.reason, v.text]);

beforeEach(() => {
  useDb(memoryDb());
  historyOn.value = true;
});

describe("place", () => {
  const { id: _id, started: _started, ...next } = version({ text: "a b", at: 60_000 });
  it("keeps two minutes of typing as one version, with the time it began", () => {
    expect(place(version(), next)).toMatchObject({ id: 1, text: "a b", at: 60_000, started: 0 });
    expect(place(version(), { ...next, at: 130_000 })).not.toHaveProperty("id");
  });
  it("does not type over a named version, a save or a text that is about to lose lines", () => {
    expect(place(version({ label: "tuned" }), next)).not.toHaveProperty("id");
    expect(place(version({ reason: "saved" }), next)).not.toHaveProperty("id");
    expect(place(version({ text: "1\n2\n3\n4\n5\n6" }), next)).not.toHaveProperty("id");
  });
  it("marks the same text as saved instead of storing it twice", () => {
    expect(place(version(), { ...next, text: "a", reason: "saved" })).toMatchObject({ id: 1, reason: "saved" });
    expect(place(version({ reason: "saved" }), { ...next, text: "a", reason: "before" })).toBeNull();
  });
});

describe("toForget", () => {
  const now = 200 * DAY;
  it("thins out by age and spares named versions", () => {
    const versions = [
      version({ id: 1, at: now - 1000 }),
      version({ id: 2, at: now - 2000 }),
      version({ id: 3, at: now - 3 * DAY }),
      version({ id: 4, at: now - 3 * DAY - 1000 }),
      version({ id: 5, at: now - 95 * DAY }),
      version({ id: 6, at: now - 95 * DAY, label: "first" }),
    ];
    const gone = toForget(versions, now);
    expect(gone).toContain(5);
    expect(gone).not.toContain(6);
    expect(gone).not.toContain(1);
    expect(gone).not.toContain(2);
  });
  it("keeps one an hour after a day", () => {
    const hour = now - 3 * DAY;
    expect(toForget([version({ id: 1, at: hour + 2000 }), version({ id: 2, at: hour + 1000 })], now)).toEqual([2]);
  });
  it("holds a file to a hundred versions", () => {
    const versions = Array.from({ length: 130 }, (_, i) => version({ id: i + 1, at: now - i }));
    expect(toForget(versions, now)).toHaveLength(30);
  });
});

describe("diffLines", () => {
  const text = (kind: string, a: string, b: string) =>
    diffLines(a, b)
      .filter((l) => l.kind === kind)
      .map((l) => l.text);
  it("finds what was added and removed, with line numbers of both sides", () => {
    const diff = diffLines("a\nb\nc\nd", "a\nc\nx\nd");
    expect(diff.map((l) => [l.kind, l.text, l.old, l.new])).toEqual([
      ["same", "a", 1, 1],
      ["del", "b", 2, undefined],
      ["same", "c", 3, 2],
      ["add", "x", undefined, 3],
      ["same", "d", 4, 4],
    ]);
    expect(countChanges(diff)).toEqual({ added: 1, removed: 1 });
  });
  it("rebuilds both texts from any pair", () => {
    let seed = 7;
    const random = (n: number) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
    for (let round = 0; round < 200; round++) {
      const make = () => Array.from({ length: random(12) }, () => "abcd"[random(4)]).join("\n");
      const [a, b] = [make(), make()];
      const diff = diffLines(a, b);
      expect(
        diff
          .filter((l) => l.kind !== "add")
          .map((l) => l.text)
          .join("\n"),
      ).toBe(a);
      expect(
        diff
          .filter((l) => l.kind !== "del")
          .map((l) => l.text)
          .join("\n"),
      ).toBe(b);
    }
  });
  it("shows a very large change as one block", () => {
    const many = (p: string) => Array.from({ length: 2500 }, (_, i) => p + i).join("\n");
    expect(text("del", many("a"), many("b"))).toHaveLength(2500);
  });
  it("folds long unchanged stretches", () => {
    const a = Array.from({ length: 30 }, (_, i) => String(i)).join("\n");
    const hunks = toHunks(diffLines(a, a.replace("\n15\n", "\nnew\n")));
    expect(hunks.map((h) => ("hidden" in h ? -h.hidden.length : h.lines.length))).toEqual([-12, 8, -11]);
  });
});

describe("following a workspace", () => {
  beforeEach(() => void jest.useFakeTimers());
  afterEach(() => void jest.useRealTimers());

  it("keeps the text before the first edit, and the text at each pause", async () => {
    const f = followFiles("w", [file()]);
    f.update([file({ content: "ab" })]);
    f.update([file({ content: "abc" })]);
    jest.advanceTimersByTime(PAUSE);
    expect(await told()).toEqual([
      ["edit", "abc"],
      ["before", "a"],
    ]);
  });
  it("keeps the text from before a large deletion in the middle of typing", async () => {
    const long = "1\n2\n3\n4\n5\n6\n7";
    const f = followFiles("w", [file({ content: "1" })]);
    f.update([file({ content: long })]);
    f.update([file({ content: "1\n2" })]);
    jest.advanceTimersByTime(PAUSE);
    expect((await told()).map(([, t]) => t)).toEqual(["1\n2", long, "1"]);
  });
  it("tells a save, a change on disk and a restore apart", async () => {
    const f = followFiles("w", [file({ path: "r.yml", saved: "a" })]);
    f.update([file({ path: "r.yml", saved: "a", content: "b" })]);
    f.update([file({ path: "r.yml", saved: "b", content: "b" })]);
    f.update([file({ path: "r.yml", saved: "c", content: "c" })]);
    f.restoring("f1");
    f.update([file({ path: "r.yml", saved: "c", content: "a" })]);
    expect(await told("r.yml")).toEqual([
      ["restored", "a"],
      ["disk", "c"],
      ["saved", "b"],
      ["before", "a"],
    ]);
  });
  it("records nothing for files that open or close", async () => {
    const f = followFiles("w", [file()]);
    f.update([file(), file({ id: "f2", content: "z" })]);
    f.update([file()]);
    expect([await told(), await told("f2")]).toEqual([[], []]);
  });
  it("moves the history along when a file gets a path or another one", async () => {
    const f = followFiles("w", [file()]);
    f.update([file({ content: "b" })]);
    f.flush();
    f.update([file({ content: "b", path: "x/r.yml", saved: "b" })]);
    expect(await told("x/r.yml")).toEqual([
      ["saved", "b"],
      ["before", "a"],
    ]);
    expect(await told()).toEqual([]);
  });
});

describe("the store", () => {
  it("lists deleted files until they come back", async () => {
    await record("w", file(), "a", "edit", 1);
    await record("w", file(), "a", "deleted", 2);
    expect((await deletedFiles("w")).map((v) => v.text)).toEqual(["a"]);
    await rekey("w", "f1", "f9");
    await record("w", file({ id: "f9" }), "a", "restored", 3);
    expect(await deletedFiles("w")).toEqual([]);
    expect(await told("f9")).toEqual([["restored", "a"]]);
  });
  it("names a version and takes the name off", async () => {
    await record("w", file(), "a", "edit");
    const [v] = await versionsOf("w", "f1");
    await nameVersion(v, " before tuning ");
    expect((await versionsOf("w", "f1"))[0].label).toBe("before tuning");
    await nameVersion((await versionsOf("w", "f1"))[0], "");
    expect((await versionsOf("w", "f1"))[0]).not.toHaveProperty("label");
  });
  it("forgets a deleted workspace, and records nothing when turned off", async () => {
    await record("w", file(), "a", "edit");
    await record("other", file(), "a", "edit");
    await forgetWorkspace("w");
    expect([(await versionsOf("w", "f1")).length, (await versionsOf("other", "f1")).length]).toEqual([0, 1]);
    historyOn.value = false;
    await record("w", file(), "b", "edit");
    expect(await told()).toEqual([]);
  });
});
