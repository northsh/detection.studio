import { beforeEach, describe, expect, it } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { createFileStore } from "@/stores/CreateFileStore";
import type { FileType } from "@/types/types";

beforeEach(() => setActivePinia(createPinia()));

let n = 0;
const store = () => createFileStore(`t${n++}`)();
const add = (fs: ReturnType<typeof store>, name: string, type: FileType = "sigma") =>
  fs.addFile({ name, content: `title: ${name}`, type });

describe("the current file and the active flags agree", () => {
  it.each([
    ["after opening", (fs: any, [a, _b]: string[]) => fs.openFile(a)],
    ["after closing the current file", (fs: any, [_a, b]: string[]) => fs.closeFile(b)],
    ["after deleting the current file", (fs: any, [_a, b]: string[]) => fs.deleteFile(b)],
    ["after closing all", (fs: any) => fs.closeAllOpenFiles()],
    ["after deleting another file", (fs: any, [a]: string[]) => fs.deleteFile(a)],
  ])("%s", (_l, act) => {
    const fs = store();
    const ids = [add(fs, "a"), add(fs, "b")];
    act(fs, ids);
    const flagged = fs.files.filter((f) => f.active).map((f) => f.id);
    expect(flagged).toEqual(fs.currentlyOpenFileId ? [fs.currentlyOpenFileId] : []);
  });

  it.each([
    ["a closed file", (fs: any, ids: string[]) => (fs.closeFile(ids[1]), ids[1]), "a"],
    ["a file that is not open", (fs: any, ids: string[]) => (fs.closeFile(ids[0]), ids[0]), "b"],
    ["the current file", (_fs: any, ids: string[]) => ids[1], "b"],
  ])("updating %s does not change which file is current", (_l, pick, current) => {
    const fs = store();
    const ids = [add(fs, "a"), add(fs, "b")];
    const target = pick(fs, ids);
    const before = fs.currentlyOpenFileId;
    fs.updateFile(target, "title: changed");
    expect(fs.getFile(target)?.content).toBe("title: changed");
    expect(fs.currentlyOpenFileId).toBe(before);
    expect(fs.getActiveFile()?.name).toBe(current);
    expect(fs.openFiles).toContain(fs.currentlyOpenFileId!);
  });
});

describe("deleteFile", () => {
  it.each([
    ["the current file", ["a", "b", "c"], "c", "b", ["a", "b"]],
    ["a file that is not current", ["a", "b", "c"], "a", "c", ["b", "c"]],
    ["the only file", ["a"], "a", null, []],
    ["an unknown id", ["a", "b"], "zzz", "b", ["a", "b"]],
  ])("deleting %s", (_l, names, del, current, open) => {
    const fs = store();
    const ids = Object.fromEntries(names.map((name) => [name, add(fs, name)]));
    fs.deleteFile(ids[del] ?? del);
    expect(fs.getActiveFile()?.name ?? null).toBe(current);
    expect(fs.openFiles.map((id) => fs.getFile(id)?.name)).toEqual(open);
  });

  it("cancels a rename of the deleted file", () => {
    const fs = store();
    const a = add(fs, "a");
    fs.startRename(a);
    fs.deleteFile(a);
    expect(fs.fileBeingEdited).toBeNull();
    expect(fs.editingFileName).toBe("");
  });

  it("keeps a rename of another file", () => {
    const fs = store();
    const a = add(fs, "a");
    const b = add(fs, "b");
    fs.startRename(a);
    fs.deleteFile(b);
    expect(fs.fileBeingEdited).toBe(a);
  });
});

describe("saveRename", () => {
  it.each([
    ["new_name", "new_name"],
    ["  padded  ", "padded"],
    ["with spaces in it", "with_spaces_in_it"],
    ["rule.yml", "rule"],
    ["rule.yaml", "rule"],
    ["rule.YML", "rule"],
    ["rule.Yaml", "rule"],
    ["rule.yml ", "rule"],
    ["rule.json", "rule.json"],
    ["my.rule.yml", "my.rule"],
    ["ymlrule", "ymlrule"],
  ])("%j → %j", (input, expected) => {
    const fs = store();
    const a = add(fs, "old");
    fs.startRename(a);
    fs.editingFileName = input;
    fs.saveRename();
    expect(fs.getFile(a)?.name).toBe(expected);
    expect(fs.fileBeingEdited).toBeNull();
  });

  it.each([[""], ["   "], [".yml"], [".yaml"], ["  .YML  "]])("keeps the old name for %j", (input) => {
    const fs = store();
    const a = add(fs, "old");
    fs.startRename(a);
    fs.editingFileName = input;
    fs.saveRename();
    expect(fs.getFile(a)?.name).toBe("old");
    expect(fs.fileBeingEdited).toBeNull();
  });

  it("keeps the files sorted by name", () => {
    const fs = store();
    const a = add(fs, "a");
    add(fs, "m");
    fs.startRename(a);
    fs.editingFileName = "z";
    fs.saveRename();
    expect(fs.files.map((f) => f.name)).toEqual(["m", "z"]);
  });
});

describe("duplicateFile", () => {
  it.each([
    [1, ["rule", "rule (copy)"]],
    [2, ["rule", "rule (copy)", "rule (copy 2)"]],
    [3, ["rule", "rule (copy)", "rule (copy 2)", "rule (copy 3)"]],
  ])("duplicating %i times gives distinct names", (times, names) => {
    const fs = store();
    const a = add(fs, "rule");
    for (let i = 0; i < times; i++) fs.duplicateFile(a);
    expect(fs.files.map((f) => f.name).sort()).toEqual(names.sort());
  });

  it.each<FileType>(["sigma", "correlation", "filter", "pipeline"])("keeps the type and content of a %s file", (type) => {
    const fs = store();
    const a = fs.addFile({ name: "f", content: "x: 1", type });
    const copy = fs.duplicateFile(a)!;
    expect(fs.getFile(copy)).toMatchObject({ type, content: "x: 1" });
    expect(fs.currentlyOpenFileId).toBe(copy);
  });

  it("returns nothing for an unknown id", () => {
    const fs = store();
    expect(fs.duplicateFile("nope")).toBeUndefined();
    expect(fs.files).toHaveLength(0);
  });
});

describe("getFile", () => {
  it.each([
    ["no argument: the current file", undefined, "b"],
    ["null", null, undefined],
    ["an unknown id", "nope", undefined],
  ])("%s", (_l, arg, expected) => {
    const fs = store();
    add(fs, "a");
    add(fs, "b");
    expect((arg === undefined ? fs.getFile(undefined as any) : fs.getFile(arg))?.name).toBe(expected);
  });
});
