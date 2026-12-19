import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { valueRange } from "@/lib/reveal";

/** The selected text, or null. */
const selected = (text: string, key: string) => {
  const range = valueRange(text, key);
  return range ? text.slice(...range) : null;
};

describe("valueRange", () => {
  it.each([
    ["User: SYSTEM", "User", "SYSTEM"],
    ["  - User: SYSTEM", "User", "SYSTEM"],
    ["User:   spaced   ", "User", "spaced"],
    ["User: SYSTEM # comment", "User", "SYSTEM"],
    ["User: a#b", "User", "a#b"],
    ['User: "quoted"', "User", "quoted"],
    ["User: 'quoted'", "User", "quoted"],
    ["User: 'it''s'", "User", "it''s"],
    ['User: "a \\" b"', "User", 'a \\" b'],
    // A `#` inside quotes is part of the value, after them a comment
    ['User: "a #b"', "User", "a #b"],
    ["User: 'a #b'", "User", "a #b"],
    ['User: "a #b" # comment', "User", "a #b"],
    ['User: "x" # "y"', "User", "x"],
    ["User: # only a comment", "User", ""],
    ["User:", "User", ""],
    ["User: &anchor value", "User", "value"],
    ["User: ''", "User", ""],
    ["User: x\r", "User", "x"],
    // Quoted and special keys
    ['"User": x', "User", "x"],
    ["'@timestamp': x", "@timestamp", "x"],
    ["process.name: x", "process.name", "x"],
    ["$var: x", "$var", "x"],
    ["Ünïcode: ✓", "Ünïcode", "✓"],
    ["a(b)+: x", "a(b)+", "x"],
    // The last one
    ["User: a\nUser: b\n  - User: c", "User", "c"],
    ["User: a\nOther: b", "User", "a"],
  ])("in %j the value of %j is %j", (text, key, expected) => {
    expect(selected(text, key)).toBe(expected);
  });

  it.each([
    ["Username: x", "User"],
    ["NotUser: x", "User"],
    ["User|contains: x", "User"],
    ["process_name: x", "process.name"],
    ["User:x", "User"],
    ["description: the User: field", "User"],
    ["", "User"],
  ])("in %j there is no %j key", (text, key) => {
    expect(valueRange(text, key)).toBeNull();
  });

  it.each(["CHANGE_ME", "with space", "#hash", "a: b", "'quoted'", '"double"', "it's", "007", "yes", "*", "\\\\srv", "ü"])(
    "finds %j as js-yaml writes it",
    (value) => {
      const text = yaml.dump({ filter: { selection: [{ "Sel.Key": "first" }, { "Sel.Key": value }] } });
      const range = valueRange(text, "Sel.Key")!;
      expect(
        yaml.load(`v: ${text.slice(range[0] - (/['"]/.test(text[range[0] - 1]) ? 1 : 0), range[1] + (/['"]/.test(text[range[1]] ?? "") ? 1 : 0))}`),
      ).toEqual({ v: value });
    },
  );
});
