import { describe, expect, it } from "bun:test";
import { escapeHtml, highlightMatches, searchLines } from "../rawSearch";

/** The text a browser shows for an HTML snippet (marks removed, entities decoded). */
const shown = (html: string) =>
  html
    .replace(/<\/?mark[^>]*>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&");
const marked = (html: string) => [...html.matchAll(/<mark[^>]*>(.*?)<\/mark>/g)].map((m) => shown(m[1]));

describe("highlightMatches", () => {
  it.each([
    ["plain word", "cmd.exe /c whoami", "whoami", ["whoami"]],
    ["case-insensitive", "CMD.EXE", "cmd", ["CMD"]],
    ["every occurrence", "a-a-a", "a", ["a", "a", "a"]],
    ["an ampersand", "a && b", "&", ["&", "&"]],
    ["a pattern that occurs inside an entity", "x < y", "lt", []],
    ["a pattern that occurs inside &amp;", "R&D", "amp", []],
    ["angle brackets", "<script>", "<script>", ["<script>"]],
    ["a less-than sign", "1 < 2", "<", ["<"]],
    ["a regex spanning an escaped char", "a<b", "a.b", ["a<b"]],
    ["a regex class", "id=42 pid=7", "\\d+", ["42", "7"]],
  ])("%s", (_l, line, pattern, marks) => {
    const html = highlightMatches(line, new RegExp(pattern, "i"));
    expect(shown(html)).toBe(line);
    expect(marked(html)).toEqual(marks);
  });

  it.each([
    ["^", "abc"],
    ["x*", "abc"],
    ["(?=b)", "abc"],
    ["$", ""],
  ])("terminates and keeps the text for the empty-matching pattern %j", (pattern, line) => {
    const html = highlightMatches(line, new RegExp(pattern, "i"));
    expect(shown(html)).toBe(line);
  });

  it("never lets line content through as markup", () => {
    const html = highlightMatches('<img src=x onerror="alert(1)">', /img/i);
    expect(html).not.toMatch(/<img/);
  });
});

describe("escapeHtml", () => {
  it.each([
    ["a & b", "a &amp; b"],
    ["<b>", "&lt;b&gt;"],
    ["&lt;", "&amp;lt;"],
    ["plain", "plain"],
  ])("%j → %j", (input, out) => expect(escapeHtml(input)).toBe(out));
});

describe("searchLines", () => {
  const lines = ["alpha", "beta", "gamma", "alphabet"];

  it.each([
    ["no pattern: first lines", "", 2, [1, 2], null],
    ["a match limit", "a", 2, [1, 2], 4],
    ["no matches", "zzz", 10, [], 0],
    ["case-insensitive", "ALPHA", 10, [1, 4], 2],
  ])("%s", (_l, pattern, limit, lineNos, count) => {
    const r = searchLines(lines, pattern, limit);
    if ("error" in r) throw new Error(r.error);
    expect(r.lines.map((l) => l.lineNo)).toEqual(lineNos);
    expect(r.matchCount).toBe(count);
    expect(r.totalLines).toBe(4);
  });

  it.each(["(", "[a-", "*"])("reports the invalid regex %j", (pattern) => {
    expect(searchLines(lines, pattern, 10)).toHaveProperty("error");
  });
});
