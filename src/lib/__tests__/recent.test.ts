import { describe, expect, it } from "bun:test";
import { reachable, remember, type RecentFile } from "@/lib/recent";
import type { FileItem } from "@/types/types";

describe("recent files", () => {
  const a = { id: "1", name: "a" };
  const b = { id: "2", name: "b", path: "rules/b.yml" };
  it("puts a file in front once, and a file on disk is known by its path", () => {
    expect(remember([a, b], { ...b, id: "9" })).toEqual([{ ...b, id: "9" }, a]);
    expect(remember([b, a], a, 1)).toEqual([a]);
  });
  it("lists what can still be opened", () => {
    const list: RecentFile[] = [a, b, { id: "3", name: "gone" }];
    const files: FileItem[] = [{ id: "1", name: "renamed", content: "", type: "sigma" }];
    expect(reachable(list, files, new Map([["rules/b.yml", {}]]))).toEqual([{ id: "1", name: "renamed", path: undefined }, b]);
    expect(reachable(list, files).map((f) => f.name)).toEqual(["renamed"]);
  });
});
