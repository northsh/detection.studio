import { afterEach, beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { useWorkspaceSharingStore } from "@/stores/ShareStore";
import {
  answerPath,
  askToMove,
  conflictRequest,
  connectFolder,
  deleteFromDisk,
  folderOf,
  followFiles,
  openEntry,
  openFolder,
  pathRequest,
  refreshFolder,
  revertFile,
  saveAll,
  saveFile,
  unsavedFiles,
} from "../session";
import { MemoryFolder } from "./memoryFolder";

vi.spyOn(console, "warn").mockImplementation(() => {});

const rule = (title: string) => `title: ${title}\ndetection:\n    s:\n        Image: a\n    condition: s\n`;
const g = globalThis as { showDirectoryPicker?: unknown };

let disk: MemoryFolder;
beforeEach(() => {
  setActivePinia(createPinia());
  pathRequest.value = conflictRequest.value = null;
  disk = new MemoryFolder("rules-repo", {
    "rules/a.yml": rule("a"),
    "rules/win.yml": rule("win").replace(/\n/g, "\r\n"),
    "pipelines/p.yml": "transformations: []\n",
    ".github/workflows/ci.yml": rule("hidden"),
    "node_modules/x/r.yml": rule("dependency"),
    "latin.yml": new Uint8Array([0xe9]),
  });
  g.showDirectoryPicker = async () => disk.handle();
});
afterEach(() => delete g.showDirectoryPicker);

async function opened(path?: string) {
  const w = (await openFolder())!;
  if (path) openEntry(w, path);
  const fs = w.fileStore();
  return { w, fs, file: () => fs.files.find((f) => f.path === path)! };
}

describe("a folder workspace", () => {
  it("lists Sigma files, and holds only those in use", async () => {
    const { w, fs } = await opened();
    expect([...folderOf(w)!.entries.keys()].sort()).toEqual(["pipelines/p.yml", "rules/a.yml", "rules/win.yml"]);
    expect(folderOf(w)!.unreadable).toEqual(["latin.yml"]);
    expect(fs.files.map((f) => f.path)).toEqual(["pipelines/p.yml"]);
    openEntry(w, "rules/a.yml");
    expect(fs.getActiveFile()?.name).toBe("a");
    expect(unsavedFiles(w)).toEqual([]);
  });

  it("opens the same folder in the workspace it has", async () => {
    const { w } = await opened();
    expect((await openFolder())!.id).toBe(w.id);
    expect(useWorkspaceStore().availableWorkspaces.filter((x) => x.folder)).toHaveLength(1);
  });

  it("does not read unchanged files twice", async () => {
    const { w } = await opened();
    const before = disk.reads;
    disk.put("rules/a.yml", rule("changed"));
    await refreshFolder(w);
    // The changed file, and the one that is not UTF-8
    expect(disk.reads - before).toBe(2);
  });

  it("saves only when asked, and keeps the line ends", async () => {
    const { w, fs, file } = await opened("rules/win.yml");
    const before = disk.text("rules/win.yml");
    fs.updateFile(file().id, rule("edited"));
    expect(disk.text("rules/win.yml")).toBe(before!);
    expect(await saveFile(w, file().id)).toBe("saved");
    expect(disk.text("rules/win.yml")).toBe(rule("edited").replace(/\n/g, "\r\n"));
    expect(unsavedFiles(w)).toEqual([]);
  });

  it("asks before it overwrites a change on disk, then does what was chosen", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("mine"));
    disk.put("rules/a.yml", rule("theirs"));
    expect(await saveFile(w, file().id)).toBe("asked");
    expect(conflictRequest.value).toMatchObject({ path: "rules/a.yml", disk: rule("theirs") });
    expect(disk.text("rules/a.yml")).toBe(rule("theirs"));
    // Looking at the folder again must not settle the question
    await refreshFolder(w);
    expect(await saveFile(w, file().id)).toBe("asked");
    expect(await saveFile(w, file().id, { overwrite: true })).toBe("saved");
    expect(disk.text("rules/a.yml")).toBe(rule("mine"));

    fs.updateFile(file().id, rule("again"));
    await revertFile(w, file().id);
    expect(file().content).toBe(rule("mine"));
  });

  it("does not lose edits to a file that was deleted on disk", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("mine"));
    disk.files.delete("rules/a.yml");
    await refreshFolder(w);
    expect(file().content).toBe(rule("mine"));
    expect(await saveFile(w, file().id)).toBe("saved");
    expect(disk.text("rules/a.yml")).toBe(rule("mine"));
  });

  it("does not undo a save with a listing made before it", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("mine"));
    await Promise.all([refreshFolder(w), saveFile(w, file().id), refreshFolder(w)]);
    expect([file().content, disk.text("rules/a.yml")]).toEqual([rule("mine"), rule("mine")]);
  });

  it("keeps what is typed while a save runs", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("one"));
    const saving = saveFile(w, file().id);
    const id = file().id;
    await Promise.resolve();
    fs.updateFile(id, rule("two"));
    await saving;
    expect(file().content).toBe(rule("two"));
  });

  it("asks where a new file goes, and refuses a path that is taken", async () => {
    const { w, fs } = await opened("rules/a.yml");
    const id = fs.addFile({ name: "new_sigma_rule", content: rule("Fresh One"), type: "sigma" });
    expect(await saveFile(w, id)).toBe("asked");
    expect(pathRequest.value?.path).toBe("rules/fresh_one.yml");
    expect(await answerPath("rules/A.yml")).toContain("already exists");
    expect(await answerPath("../out.yml")).toBeString();
    expect(await answerPath("rules/new/fresh")).toBeUndefined();
    expect(disk.text("rules/new/fresh.yml")).toBe(rule("Fresh One"));
    expect(fs.getFile(id)).toMatchObject({ name: "fresh", path: "rules/new/fresh.yml" });
  });

  it("moves a file with its bytes, and its unsaved edits stay unsaved", async () => {
    const { w, fs, file } = await opened("rules/win.yml");
    const id = file().id;
    const bytes = disk.text("rules/win.yml")!;
    fs.updateFile(id, rule("edited"));
    askToMove(w, "rules/win.yml");
    expect(await answerPath("rules/a.yml")).toContain("already exists");
    expect(await answerPath("windows/w.yml")).toBeUndefined();
    expect([disk.text("windows/w.yml"), disk.files.has("rules/win.yml")]).toEqual([bytes, false]);
    expect(fs.getFile(id)).toMatchObject({ path: "windows/w.yml", content: rule("edited") });
    expect(unsavedFiles(w)).toHaveLength(1);
  });

  it("deletes from disk and closes the tab", async () => {
    const { w, fs } = await opened("rules/a.yml");
    await deleteFromDisk(w, "rules/a.yml");
    expect(disk.files.has("rules/a.yml")).toBe(false);
    expect(fs.openFiles).toEqual([]);
  });

  it("saves every edited file, then asks about a new one", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("1"));
    fs.addFile({ name: "new_sigma_rule", content: rule("n"), type: "sigma" });
    await saveAll(w);
    expect(disk.text("rules/a.yml")).toBe(rule("1"));
    expect(pathRequest.value?.move).toBe(false);
  });

  it("writes nothing without permission", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("mine"));
    disk.permission.readwrite = "denied";
    expect(await saveFile(w, file().id)).toBe("failed");
    expect([disk.text("rules/a.yml"), file().content]).toEqual([rule("a"), rule("mine")]);
  });

  it("locks when the browser takes the permission back, and keeps edits", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("mine"));
    disk.permission.read = "prompt";
    await refreshFolder(w);
    expect(folderOf(w)!.status).toBe("locked");
    expect(file().content).toBe(rule("mine"));
    disk.permission.read = "granted";
    await connectFolder(w, true);
    expect(folderOf(w)!.status).toBe("ready");
  });

  it("lets go of a closed rule", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    openEntry(w, "rules/win.yml");
    w.sigmaStore().active_sigma_rule_file_id = fs.files.find((f) => f.path === "rules/win.yml")!.id;
    fs.closeFile(file().id);
    followFiles(w);
    expect(fs.files.map((f) => f.path).sort()).toEqual(["pipelines/p.yml", "rules/win.yml"]);
  });

  it("shares what is open and applied, without paths", async () => {
    const { w, fs, file } = await opened("rules/a.yml");
    fs.updateFile(file().id, rule("mine"));
    const shared = useWorkspaceSharingStore().serializeWorkspace(w);
    // The pipeline is turned off, so it stays out of the link
    expect(shared.fileState.files).toEqual([{ id: file().id, name: "a", type: "sigma", content: rule("mine") }]);
  });
});
