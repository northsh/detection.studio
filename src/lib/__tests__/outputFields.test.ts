import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { Token } from "prism-code-editor/prism";
import { fieldPattern, markFieldTokens, outputNames, ruleFieldFor, FIELD_TOKEN } from "@/lib/outputFields";
import { exclusionFilter, ruleInfo, sampleValues, withRuleId } from "@/lib/fieldFilter";

const fieldsOf = (tokens: unknown[]): string[] =>
  tokens.flatMap((t) =>
    t instanceof Token
      ? t.type === FIELD_TOKEN
        ? [t.content as string]
        : Array.isArray(t.content)
          ? fieldsOf(t.content)
          : []
      : [],
  );

describe("output field tokens", () => {
  it("matches whole names only", () => {
    const re = fieldPattern(["Image", "process.executable", "@Image"])!;
    expect('Image="*\\\\Image.exe" ParentImage=x process.executable:y @Image:z'.match(re)).toEqual([
      "Image",
      "process.executable",
      "@Image",
    ]);
  });

  it("wraps field names in plain text and inside other tokens", () => {
    const tokens = ['Image="x" ', new Token("string", "where CommandLine like y", "")];
    markFieldTokens(tokens, ["Image", "CommandLine"]);
    expect(fieldsOf(tokens)).toEqual(["Image", "CommandLine"]);
    expect(tokens[0]).toEqual(expect.objectContaining({ type: FIELD_TOKEN, content: "Image" }));
  });

  it("maps output names back to rule fields", () => {
    const fields = [{ field: "Image", outputs: ["process.executable"] }];
    expect(ruleFieldFor("process.executable", fields)?.field).toBe("Image");
    expect(ruleFieldFor("Other", fields)).toBeUndefined();
  });
});

const RULE = "title: Whoami\nid: r-1\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    Image: x\n  condition: sel\n";

describe("exclusion filters", () => {
  it("creates a filter for the rule", () => {
    const info = ruleInfo(RULE)!;
    const doc = yaml.load(exclusionFilter({ ...info, id: info.id! }, { field: "User", modifier: "endswith", value: "$" })) as never;
    expect(doc).toMatchObject({
      title: "Exclusions for Whoami",
      logsource: { product: "windows", category: "process_creation" },
      filter: { rules: ["r-1"], selection: [{ "User|endswith": "$" }], condition: "not selection" },
    });
  });

  it("adds to an existing filter without duplicates", () => {
    const rule = { id: "r-1", logsource: {} };
    let text = exclusionFilter(rule, { field: "User", modifier: "equals", value: "SYSTEM" });
    text = exclusionFilter(rule, { field: "EventID", modifier: "equals", value: "4688" }, text);
    text = exclusionFilter(rule, { field: "User", modifier: "equals", value: "SYSTEM" }, text);
    // Not duplicated; moved last, where the editor selects the key's value
    expect((yaml.load(text) as { filter: { selection: unknown[] } }).filter.selection).toEqual([
      { EventID: 4688 },
      { User: "SYSTEM" },
    ]);
  });

  it("adds an id to rules without one", () => {
    expect(withRuleId("title: T\nlevel: low\n", "abc")).toBe("title: T\nid: abc\nlevel: low\n");
  });

  it("collects sample values, most common first", () => {
    const events = JSON.stringify([{ User: "a" }, { User: "b" }, { User: "b" }, { process: { name: "x" } }]);
    expect(sampleValues(events, "User")).toEqual(["b", "a"]);
    expect(sampleValues(events, "process.name")).toEqual(["x"]);
    expect(sampleValues('{"User":"n"}\n{"User":"m"}', "User")).toEqual(["n", "m"]);
  });
});

describe("fieldPattern", () => {
  const matches = (names: string[], text: string) => text.match(fieldPattern(names)!) ?? [];

  it.each([
    [["Image"], "Image=x", ["Image"]],
    [["Image"], "ParentImage=x", []],
    [["Image"], "Image2=x", []],
    [["Image"], "Image_x=x", []],
    [["Image"], "x.Image=1", []],
    [["Image"], "Image.y=1", []],
    [["Image"], "@Image=1", []],
    [["Image"], "$Image=1", []],
    [["Image"], "a-Image=1", []],
    [["Image"], "(Image=1)", ["Image"]],
    [["Image"], "`Image`", ["Image"]],
    [["Image"], '"Image"', ["Image"]],
    [["Image"], "image=1", []],
    [["process.name"], "process.name:x process_name:y processXname:z", ["process.name"]],
    [["@timestamp"], "@timestamp > 1", ["@timestamp"]],
    [["a$b"], "a$b=1 ab=2", ["a$b"]],
    [["field(x)"], "field(x)=1", ["field(x)"]],
    [["a+b", "a"], "a+b a", ["a+b", "a"]],
    // Longest name first
    [["process", "process.name"], "process.name=1 process=2", ["process.name", "process"]],
    // Names in other scripts, and next to letters of other scripts
    [["Name"], "éName=1 Namé=2 Name=3", ["Name"]],
    [["Benutzer"], "Benutzerü=1 Benutzer=2", ["Benutzer"]],
    [["Ünïcode"], "Ünïcode=1 xÜnïcode=2", ["Ünïcode"]],
    [["имя"], "имя=1 фимя=2", ["имя"]],
    [["名前"], "名前=1 新名前=2", ["名前"]],
  ])("%j in %j", (names, text, expected) => {
    expect<string[]>(matches(names, text)).toEqual(expected);
  });

  it.each([[[]], [[""]], [["", ""]]])("no pattern for %j", (names) => {
    expect(fieldPattern(names)).toBeNull();
  });

  it("is reusable across calls (global lastIndex reset)", () => {
    const tokens1 = ["Image=1"];
    const tokens2 = ["Image=2"];
    markFieldTokens(tokens1, ["Image"]);
    markFieldTokens(tokens2, ["Image"]);
    expect(fieldsOf(tokens1)).toEqual(["Image"]);
    expect(fieldsOf(tokens2)).toEqual(["Image"]);
  });

  it.each([
    [["a", "b"], "a b", ["a", "b"]],
    [["a"], "a a a", ["a", "a", "a"]],
    [["a"], "", []],
    [["a"], "xyz", []],
  ])("marks %j in %j", (names, text, expected) => {
    const tokens: (string | Token)[] = [text];
    markFieldTokens(tokens, names);
    expect(fieldsOf(tokens)).toEqual(expected);
    // The text is unchanged
    const flat = (ts: (string | Token)[]): string => ts.map((t) => (typeof t === "string" ? t : typeof t.content === "string" ? t.content : flat(t.content))).join("");
    expect(flat(tokens)).toBe(text);
  });

  it("does not mark inside a field token twice", () => {
    const tokens: (string | Token)[] = [new Token(FIELD_TOKEN, "Image", "Image"), " Image"];
    markFieldTokens(tokens, ["Image"]);
    markFieldTokens(tokens, ["Image"]);
    expect(fieldsOf(tokens)).toEqual(["Image", "Image"]);
  });
});

describe("ruleFieldFor and outputNames", () => {
  const fields = [
    { field: "Image", outputs: ["process.executable"] },
    { field: "User", outputs: ["user.name", "winlog.user.name"] },
    { field: "process.executable", outputs: ["proc"] },
    { field: "Unmapped", outputs: ["Unmapped"] },
  ];
  it.each([
    ["process.executable", "Image"],
    ["user.name", "User"],
    ["winlog.user.name", "User"],
    ["proc", "process.executable"],
    ["Unmapped", "Unmapped"],
    ["image", undefined],
    ["", undefined],
  ])("%j belongs to %j", (output, expected) => {
    expect(ruleFieldFor(output, fields)?.field).toBe(expected);
  });

  it("lists every output name", () => {
    expect(outputNames(fields)).toEqual(["process.executable", "user.name", "winlog.user.name", "proc", "Unmapped"]);
    expect(outputNames([])).toEqual([]);
  });
});
