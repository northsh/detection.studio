import { describe, expect, it } from "bun:test";
import type { FileItem } from "@/types/types";
import { TEST_TEMPLATE, VM_TEMPLATE } from "@/lib/lab/files";
import {
  checkPath,
  countedPaths,
  decodeFile,
  encodeFile,
  fileTypeOf,
  followFolder,
  isConflict,
  ruleIndex,
  suggestPath,
  titleOf,
  treeRows,
  type FolderEntry,
} from "../files";

const rule = (title: string, id = "") =>
  `title: ${title}\n${id && `id: ${id}\n`}logsource:\n    category: process_creation\ndetection:\n    s:\n        Image: a\n    condition: s\n`;
const PIPELINE = "name: p\ntransformations: []\n";
const FILTER = "title: f\nlogsource:\n    category: process_creation\nfilter:\n    rules: any\n    s:\n        User: a\n    condition: not s\n";
const correlation = (...refs: string[]) =>
  `title: c\ncorrelation:\n    type: temporal\n    rules:\n${refs.map((r) => `        - ${r}\n`).join("")}    timespan: 5m\n`;

const entry = (path: string, text: string): FolderEntry => ({
  path,
  text,
  type: fileTypeOf(text),
  title: titleOf(text),
  modified: 1,
  size: 1,
  crlf: false,
  bom: false,
});
const folder = (files: Record<string, string>) => new Map(Object.entries(files).map(([p, t]) => [p, entry(p, t)]));
const open = (path: string, saved: string, content = saved, extra: Partial<FileItem> = {}): FileItem => ({
  id: path,
  name: path,
  path,
  type: "sigma",
  content,
  saved,
  ...extra,
});
let n = 0;
const follow = (files: FileItem[], entries: Map<string, FolderEntry>, keep: string[] = []) => followFolder(files, entries, new Set(keep), () => `new${n++}`);

describe("file types", () => {
  it.each([
    [rule("x"), "sigma"],
    [correlation("a"), "correlation"],
    [`${rule("x")}---\n${correlation("x")}`, "correlation"],
    [FILTER, "filter"],
    [PIPELINE, "pipeline"],
    ["postprocessing:\n  - type: embed\n", "pipeline"],
    [TEST_TEMPLATE, "test"],
    [VM_TEMPLATE, "vm"],
    ["name: CI\non: push\njobs: {}\n", null],
    ["title: Site\nsteps:\n  - script: ls\n", null],
    ["title: broken\ndetection:\n  sel: [\n", "sigma"],
  ])("reads %j", (text, type) => expect(fileTypeOf(text)).toBe(type as never));

  it("reads quoted titles", () => expect([titleOf('title: "A: b"\n'), titleOf("title:\n"), titleOf("a: b")]).toEqual(["A: b", undefined, undefined]));
});

describe("bytes", () => {
  const bytes = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer;
  it.each(["a\nb\n", "a\r\nb\r\n", "\uFEFFa\r\nb", "", "é\n"])("writes %j back as it was", (raw) => {
    const d = decodeFile(bytes(raw))!;
    expect(d.text).not.toMatch(/[\r\uFEFF]/);
    expect(encodeFile(d.text, d)).toBe(raw);
  });
  it("leaves a file that is not UTF-8 alone", () => expect(decodeFile(new Uint8Array([0x63, 0xe9, 0x0a]).buffer)).toBeNull());
});

describe("following the folder", () => {
  it("takes a change on disk when the file has no edits", () => {
    const [f] = follow([open("a.yml", rule("old"))], folder({ "a.yml": rule("new") }), ["a.yml"]);
    expect([f.content, f.saved]).toEqual([rule("new"), rule("new")]);
  });

  it("keeps edits when the disk changed, and calls it a conflict", () => {
    const entries = folder({ "a.yml": rule("theirs") });
    const [f] = follow([open("a.yml", rule("old"), rule("mine"))], entries);
    expect([f.content, f.saved, isConflict(f, entries)]).toEqual([rule("mine"), rule("old"), true]);
  });

  it("settles when both made the same change", () => {
    const entries = folder({ "a.yml": rule("same") });
    const [f] = follow([open("a.yml", rule("old"), rule("same"))], entries, ["a.yml"]);
    expect([f.saved, isConflict(f, entries)]).toEqual([rule("same"), false]);
  });

  it("drops a deleted file, but not its edits", () => {
    const files = [open("a.yml", "x"), open("b.yml", "x", "edited")];
    const next = follow(files, folder({}), ["a.yml", "b.yml"]);
    expect(next.map((f) => [f.path, f.content, f.saved])).toEqual([["b.yml", "edited", undefined]]);
  });

  it("lets go of closed rules and keeps open, edited and new ones", () => {
    const entries = folder({ "a.yml": rule("a"), "b.yml": rule("b"), "c.yml": rule("c") });
    const files = [open("a.yml", rule("a")), open("b.yml", rule("b")), open("c.yml", rule("c"), "edited"), { ...open("", "x"), path: undefined, id: "fresh" }];
    expect(follow(files, entries, ["b.yml"]).map((f) => f.id)).toEqual(["b.yml", "c.yml", "fresh"]);
  });

  it("loads filters turned on and pipelines turned off, and remembers a switch", () => {
    const entries = folder({ "f.yml": FILTER, "p.yml": PIPELINE });
    const first = follow([], entries);
    expect(first.map((f) => [f.path, !!f.off])).toEqual([
      ["f.yml", false],
      ["p.yml", true],
    ]);
    const switched = first.map((f) => ({ ...f, off: !f.off }));
    expect(follow(switched, entries).map((f) => !!f.off)).toEqual([true, false]);
  });

  it("loads the rules an open correlation counts, through other correlations too", () => {
    const entries = folder({
      "a.yml": rule("a", "id-a"),
      "b.yml": `${rule("b")}name: rule_b\n`,
      "in.yml": `${correlation("rule_b")}name: inner\n`,
      "z.yml": rule("z"),
    });
    const c = open("c.yml", "", correlation("id-a", "inner"), { type: "correlation" });
    expect(new Set(follow([c], entries).map((f) => f.path))).toEqual(new Set(["c.yml", "a.yml", "in.yml", "b.yml"]));
  });

  it("does not loop on correlations that count each other", () => {
    const entries = folder({ "x.yml": `${correlation("y")}name: x\n`, "y.yml": `${correlation("x")}name: y\n` });
    expect(countedPaths("x.yml", entries.get("x.yml")!.text, ruleIndex(entries.values()), (p) => entries.get(p)?.text)).toEqual(["y.yml"]);
  });

  it("returns the same items when nothing changed", () => {
    const entries = folder({ "a.yml": rule("a") });
    const files = [open("a.yml", rule("a"))];
    expect(follow(files, entries, ["a.yml"])[0]).toBe(files[0]);
  });
});

describe("paths", () => {
  it.each([
    [" rules\\win\\a ", "rules/win/a.yml"],
    ["a.YAML", "a.YAML"],
    ["a.b", "a.b.yml"],
  ])("tidies %j", (input, path) => expect(checkPath(input)).toEqual({ path }));
  it.each(["", "/etc/a.yml", "a//b.yml", "../a.yml", "a/../../b.yml", ".git/config", "a:b.yml", "dir./a.yml", "a/"])("refuses %j", (input) =>
    expect(checkPath(input)).toHaveProperty("error"),
  );

  it("puts a new rule beside the open one, named after its title", () => {
    const entries = folder({ "rules/win/a.yml": rule("a"), "rules/linux/b.yml": rule("b"), "rules/linux/c.yml": rule("c") });
    const file = { name: "new_sigma_rule", type: "sigma" as const, content: rule("LSASS: Memory Read!") };
    expect(suggestPath(file, entries, "rules/win/a.yml")).toBe("rules/win/lsass_memory_read.yml");
    expect(suggestPath(file, entries)).toBe("rules/linux/lsass_memory_read.yml");
    expect(suggestPath({ name: "a_exclusions", type: "filter", content: FILTER }, entries, "rules/win/a.yml")).toBe("filters/a_exclusions.yml");
  });
  it("does not suggest a name that is taken in another case", () =>
    expect(suggestPath({ name: "x", type: "sigma", content: "" }, folder({ "X.yml": rule("a") }))).toBe("x_2.yml"));
});

describe("the tree", () => {
  const entries = folder({ "rules/win/b10.yml": rule("Ten"), "rules/win/b9.yml": rule("Nine"), "a.yml": rule("Top"), "rules/ci.yml": "jobs: {}" });
  const names = (open: string[], q = "") => treeRows(entries.values(), new Set(open), q).map((r) => `${" ".repeat(r.depth)}${r.name}`);
  it("lists folders first, then files in natural order", () => {
    expect(names([])).toEqual(["rules", "a"]);
    expect(names(["rules", "rules/win"])).toEqual(["rules", " win", "  b9", "  b10", "a"]);
  });
  it("opens the folders of matches by path or title", () => expect(names([], "win ten")).toEqual(["rules", " win", "  b10"]));
  it("counts the Sigma files alone", () => expect(treeRows(entries.values(), new Set())[0]).toMatchObject({ count: 2 }));
});
