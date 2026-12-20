import { describe, expect, it } from "bun:test";
import { prismGrammar, queryLanguageFor, QUERY_SPECS } from "../queryLanguages";

describe("query languages", () => {
  it("builds a Prism grammar for every spec", () => {
    for (const spec of Object.values(QUERY_SPECS)) {
      const grammar = prismGrammar(spec);
      expect(grammar.keyword).toBeInstanceOf(RegExp);
      expect(grammar.punctuation.test("[")).toBe(true);
    }
  });

  it("reads a YARA-L variable, regex and keyword", () => {
    const g = prismGrammar(QUERY_SPECS.yaral);
    expect(g.variable.exec("$e.principal")?.[0]).toBe("$e");
    expect(g.regex.exec("= /whoami\\.exe$/ nocase")?.[0]).toBe("/whoami\\.exe$/");
    expect(g.keyword.test("condition")).toBe(true);
  });

  it("picks the language from target and format", () => {
    expect(queryLanguageFor("secops", "default")).toBe("udm");
    expect(queryLanguageFor("secops", "yara_l")).toBe("yaral");
    expect(queryLanguageFor("esql", "default")).toBe("esql");
    expect(queryLanguageFor("esql", "siem_rule_ndjson")).toBeUndefined();
    expect(queryLanguageFor("loki", "default")).toBe("logql");
    expect(queryLanguageFor("loki", "ruler")).toBeUndefined();
    expect(queryLanguageFor("splunk", "default")).toBeUndefined();
  });
});

describe("query languages in the Studio output", () => {
  it("keeps dotted field names whole, so the Studio can mark them", async () => {
    const { languages, tokenizeText } = await import("prism-code-editor/prism");
    const { markFieldTokens, FIELD_TOKEN } = await import("../outputFields");
    for (const [id, spec] of Object.entries(QUERY_SPECS)) languages[id] ??= prismGrammar(spec);
    const query = 'from logs-* | where to_lower(process.command_line) like "*whoami*" and destination.as.number == 64496';
    const tokens = tokenizeText(query, languages.esql);
    markFieldTokens(tokens, ["process.command_line", "destination.as.number"]);
    const marked: string[] = [];
    const walk = (list: typeof tokens) => {
      for (const t of list) {
        if (typeof t === "string") continue;
        if (t.type === FIELD_TOKEN) marked.push(typeof t.content === "string" ? t.content : "");
        else if (typeof t.content !== "string") walk(t.content);
      }
    };
    walk(tokens);
    expect(marked).toEqual(["process.command_line", "destination.as.number"]);
  });
});
