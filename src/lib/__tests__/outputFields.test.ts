import { describe, expect, it } from "vitest";
import * as yaml from "js-yaml";
import { Token } from "prism-code-editor/prism";
import { fieldPattern, markFieldTokens, ruleFieldFor, FIELD_TOKEN } from "@/lib/outputFields";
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
    expect((yaml.load(text) as { filter: { selection: unknown[] } }).filter.selection).toEqual([
      { User: "SYSTEM" },
      { EventID: 4688 },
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
