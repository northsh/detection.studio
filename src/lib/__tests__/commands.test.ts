import { describe, expect, it } from "bun:test";
import { allCommands, matchesShortcut, matchScore, menuRows, rank, registerCommands, shortcutKeys, type Command } from "@/lib/commands";

const key = (k: string, mods: Partial<Record<"metaKey" | "ctrlKey" | "shiftKey" | "altKey", boolean>> = {}) => ({
  key: k,
  metaKey: false,
  ctrlKey: false,
  shiftKey: false,
  altKey: false,
  ...mods,
});

describe("shortcuts", () => {
  it("uses ⌘ on a Mac and Ctrl elsewhere", () => {
    expect(matchesShortcut(key("s", { metaKey: true }), "mod+s", true)).toBe(true);
    // Ctrl+K deletes to the end of the line in a Mac text field
    expect(matchesShortcut(key("k", { ctrlKey: true }), "mod+k", true)).toBe(false);
    expect(matchesShortcut(key("K", { ctrlKey: true }), "mod+k", false)).toBe(true);
  });
  it("needs the exact modifiers", () => {
    expect(matchesShortcut(key("s"), "mod+s", false)).toBe(false);
    expect(matchesShortcut(key("S", { ctrlKey: true, shiftKey: true }), "mod+s", false)).toBe(false);
    // AltGr arrives as Ctrl+Alt on Windows and types a character
    expect(matchesShortcut(key("s", { ctrlKey: true, altKey: true }), "mod+s", false)).toBe(false);
  });
  it("prints the keys of the keyboard", () => {
    expect([shortcutKeys("shift+alt+down", true), shortcutKeys("mod+shift+s", true), shortcutKeys("mod+k", false)]).toEqual([
      ["⇧", "⌥", "↓"],
      ["⌘", "⇧", "S"],
      ["Ctrl", "K"],
    ]);
  });
});

describe("matching", () => {
  it("needs every word, in any order", () => {
    expect(matchScore("rule new", "New rule: file event")).toBeGreaterThan(0);
    expect(matchScore("new pipeline", "New rule: file event")).toBe(0);
    expect(matchScore("bulk", "Convert all rules", "bulk export")).toBe(2);
  });
  it("puts the start of the title before the start of a word, then the middle", () => {
    const titles = ["Reshare", "Open a share link", "Share the workspace"];
    expect(rank(titles, "share", (t) => [t])).toEqual(["Share the workspace", "Open a share link", "Reshare"]);
  });
  it("puts the exact name before a longer one", () => expect(rank(["tool_79", "tool_7"], "tool_7", (t) => [t])).toEqual(["tool_7", "tool_79"]));
  it("keeps the order without a query", () => expect(rank([3, 1, 2], " ", (n) => [String(n)], 2)).toEqual([3, 1]));
});

describe("the registry", () => {
  const command = (id: string, title: string): Command => ({ id, title, group: "g", run: () => {} });
  it("forgets a component's commands, but not a newer one with the same id", () => {
    const removeOld = registerCommands([command("a", "old"), command("b", "b")]);
    const removeNew = registerCommands([command("a", "new")]);
    removeOld();
    expect(allCommands().map((c) => c.title)).toEqual(["new"]);
    removeNew();
    expect(allCommands()).toEqual([]);
  });
});

describe("menus", () => {
  it("leaves out missing commands, empty submenus and stray lines", () => {
    const remove = registerCommands([{ id: "a", title: "A", group: "g", run: () => {} }]);
    const rows = menuRows([
      null,
      "missing",
      { label: "Empty", entries: () => [{ heading: "Files" }, "missing"] },
      "a",
      null,
      "missing",
      null,
      { label: "Sub", entries: () => ["a"] },
      null,
    ]);
    expect(rows.map((r) => ("command" in r ? r.command.id : "label" in r ? r.label : "line"))).toEqual(["a", "line", "Sub"]);
    remove();
  });
});
