import { describe, expect, it } from "bun:test";
import JSZip from "jszip";
import { combinedFile, queryKind, zipQueries, ruleTitle, safeName, type BulkResult } from "@/lib/bulkExport";

const results: BulkResult[] = [
  { name: "whoami", title: "Whoami Execution", query: 'Image="*\\\\whoami.exe"' },
  { name: "bad rule", error: "Traceback...\nsigma.exceptions.SigmaFeatureNotSupportedByBackendError: Nope" },
  { name: "net", title: "Net Use", query: 'Image="*\\\\net.exe"' },
];

describe("bulk export", () => {
  it("picks extensions and comments by target and format", () => {
    expect(queryKind("splunk", "default").extension).toBe("spl");
    expect(queryKind("splunk", "savedsearches", "[x]\nsearch = a").extension).toBe("conf");
    expect(queryKind("esql", "kibana_ndjson", '{"a":1}').merge).toBe("ndjson");
    expect(queryKind("lucene", "dsl_lucene", '{\n "query": {}}').merge).toBe("json");
    expect(queryKind("loki", "ruler", "groups:\n").extension).toBe("yml");
    expect(queryKind("sqlite", "default", "SELECT").extension).toBe("sql");
    expect(queryKind("secops", "yara_l", "rule a {").extension).toBe("yaral");
    expect(queryKind("kusto", "default").comment!("x")).toBe("// x");
  });

  it("joins text queries with a titled comment and lists failures", () => {
    const text = combinedFile(results, queryKind("splunk", "default"));
    expect(text).toBe(
      '```Whoami Execution```\nImage="*\\\\whoami.exe"\n\n```Net Use```\nImage="*\\\\net.exe"\n\n```1 rule could not be converted:```\n```  bad rule: Nope```\n',
    );
  });

  it("merges JSON outputs into one array and NDJSON into lines", () => {
    const json: BulkResult[] = [
      { name: "a", query: '{"q": 1}' },
      { name: "b", query: '[{"q": 2}, {"q": 3}]' },
    ];
    expect(JSON.parse(combinedFile(json, queryKind("lucene", "dsl_lucene", json[0].query)))).toEqual([{ q: 1 }, { q: 2 }, { q: 3 }]);
    const nd: BulkResult[] = [
      { name: "a", query: '{"q": 1}' },
      { name: "b", query: '{"q": 2}\n{"q": 3}' },
    ];
    expect(combinedFile(nd, queryKind("esql", "kibana_ndjson"))).toBe('{"q":1}\n{"q":2}\n{"q":3}\n');
  });

  it("zips one file per rule with a README", async () => {
    const blob = await zipQueries([...results, { name: "whoami", query: "dup" }], queryKind("splunk", "default"), { siemName: "Splunk", format: "default" });
    const zip = await JSZip.loadAsync(await blob.arrayBuffer());
    expect(Object.keys(zip.files).sort()).toEqual(["README.md", "net.spl", "whoami.spl", "whoami_1.spl"]);
    const readme = await zip.file("README.md")!.async("string");
    expect(readme).toContain("Rules converted: 3 of 4");
    expect(readme).toContain("- `bad rule`: Nope");
  });

  it("reads titles and makes safe names", () => {
    expect(ruleTitle("id: 1\ntitle: 'Hello World'\n")).toBe("Hello World");
    expect(safeName("my rule/../x")).toBe("my_rule_.._x");
  });
});

describe("queryKind", () => {
  it.each([
    // [siem, format, sample, extension, merge]
    ["loki", "default", '{job=~".+"} |= "whoami"', "txt", "text"],
    ["loki", "default", '{job=~".+"} | json | Image=~"x"', "txt", "text"],
    ["loki", "default", 'sum(count_over_time({job=~".+"}[5m]))', "txt", "text"],
    ["splunk", "default", "[search index=x] | table a", "spl", "text"],
    ["splunk", "savedsearches", "[x]\nsearch = a", "conf", "text"],
    ["splunk", "default", "[x]\nsearch = a", "spl", "text"],
    ["lucene", "dsl_lucene", '{\n "query": {}}', "json", "json"],
    ["lucene", "dsl_lucene", '[{"a": 1}]', "json", "json"],
    ["lucene", "dsl_lucene", '{"a": 1}\n{"b": 2}', "json", "json"],
    ["lucene", "default", "process.name:x", "txt", "text"],
    ["esql", "kibana_ndjson", '{"a":1}', "ndjson", "ndjson"],
    ["esql", "default", "from logs-* | where a == 1", "txt", "text"],
    ["loki", "ruler", "groups:\n  - name: x", "yml", "text"],
    ["sqlite", "default", "SELECT * FROM logs", "sql", "text"],
    ["kusto", "default", "DeviceProcessEvents | where x", "kql", "text"],
    ["splunk", "default", "", "spl", "text"],
    ["unknown", "default", "x", "txt", "text"],
    ["cloudflare", "default", 'lower(http.user_agent) contains "x"', "txt", "text"],
    ["cloudflare", "rule", '{"action": "log", "expression": "x"}', "json", "json"],
    ["cloudflare", "terraform", 'resource "cloudflare_ruleset" "x" {}', "tf", "text"],
  ])("%s/%s %j is .%s merged as %s", (siem, format, sample, extension, merge) => {
    expect(queryKind(siem, format, sample)).toMatchObject({ extension, merge });
  });

  it.each([
    ['{job=~".+"} |= "a"', '{job=~".+"} |= "b"'],
    ['{job="x"}', '{job="y"} != "z"'],
  ])("joins LogQL queries %j and %j as text", (a, b) => {
    const kind = queryKind("loki", "default", a);
    expect(
      combinedFile(
        [
          { name: "a", query: a },
          { name: "b", query: b },
        ],
        kind,
      ),
    ).toBe(`# a\n${a}\n\n# b\n${b}\n`);
  });
});

describe("combinedFile comments", () => {
  it.each([
    ["kusto", "Line one\nline two", "// Line one line two"],
    ["sqlite", "A\r\n  B", "-- A B"],
    ["splunk", "With ``` ticks", "```With ''' ticks```"],
    ["unknown", "plain", "# plain"],
  ])("%s titles %j become one comment line %j", (siem, title, expected) => {
    const text = combinedFile([{ name: "n", title, query: "q" }], queryKind(siem, "default"));
    expect(text).toBe(`${expected}\nq\n`);
  });

  it.each([
    [[{ name: "a", error: "E" }], "# 1 rule could not be converted:\n#   a: E\n"],
    [
      [
        { name: "a", error: "E" },
        { name: "b", error: "x\nValueError: F" },
      ],
      "# 2 rules could not be converted:\n#   a: E\n#   b: F\n",
    ],
    [[], "\n"],
  ])("lists failures %j", (results, expected) => {
    expect(combinedFile(results, queryKind("unknown", "default"))).toBe(expected);
  });
});

describe("zipQueries file names", () => {
  const namesOf = async (names: string[]) => {
    const blob = await zipQueries(
      names.map((name) => ({ name, query: name })),
      queryKind("splunk", "default"),
      { siemName: "Splunk", format: "default" },
    );
    const zip = await JSZip.loadAsync(await blob.arrayBuffer());
    const files = Object.keys(zip.files).filter((f) => f !== "README.md");
    // Every rule has its own file with its own query
    const contents = await Promise.all(files.map((f) => zip.file(f)!.async("string")));
    return { files, contents };
  };

  it.each([
    [
      ["a", "a"],
      ["a.spl", "a_1.spl"],
    ],
    [
      ["a", "a", "a"],
      ["a.spl", "a_1.spl", "a_2.spl"],
    ],
    // A name that is the suffixed form of another
    [
      ["a", "a", "a_1"],
      ["a.spl", "a_1.spl", "a_1_1.spl"],
    ],
    [
      ["a_1", "a", "a"],
      ["a_1.spl", "a.spl", "a_2.spl"],
    ],
    // One file on case-insensitive file systems
    [
      ["Rule", "rule"],
      ["Rule.spl", "rule_1.spl"],
    ],
    // Different names that are the same once safe
    [
      ["a b", "a/b", "a_b"],
      ["a_b.spl", "a_b_1.spl", "a_b_2.spl"],
    ],
  ])("%j are saved as %j", async (names, expected) => {
    const { files, contents } = await namesOf(names);
    expect(files).toEqual(expected);
    expect(contents.sort()).toEqual(names.map((n) => `${n}\n`).sort());
  });
});

describe("safeName", () => {
  it.each([
    ["my rule/../x", "my_rule_.._x"],
    ["plain", "plain"],
    ["", "rule"],
    ["///", "rule"],
    [".hidden", "hidden"],
    ["..", "rule"],
    ["trailing.", "trailing"],
    ["Règle d'accès", "Règle_d_accès"],
    ["规则", "规则"],
    ['a:b*c?d"e<f>g|h', "a_b_c_d_e_f_g_h"],
    ["con", "con_"],
    ["NUL", "NUL_"],
    ["com1.x", "com1_.x"],
    ["console", "console"],
    ["lpt", "lpt"],
  ])("%j → %j", (name, expected) => {
    expect(safeName(name)).toBe(expected);
  });
});

describe("ruleTitle", () => {
  it.each([
    ["title: Plain\n", "Plain"],
    ["id: 1\ntitle: 'Hello World'\n", "Hello World"],
    ['title: "Double"\n', "Double"],
    ["title: 'It''s quoted'\n", "It's quoted"],
    ['title: "Say \\"hi\\""\n', 'Say "hi"'],
    ["title: Plain # comment\n", "Plain"],
    ['title: "Quoted" # comment\n', "Quoted"],
    ["title: a#b\n", "a#b"],
    ["title: >\n  Folded\n  title\nid: 1\n", "Folded title"],
    ["title: |\n  Literal\n  title\n", "Literal title"],
    ["title: Very long\n  continued\nid: 1\n", "Very long continued"],
    ["title: 'Quote: inside'\n", "Quote: inside"],
    ["title: Ünïcode ✓\n", "Ünïcode ✓"],
    ["title: 42\n", "42"],
    ["title: T\r\nid: 1\r\n", "T"],
    // No title
    ["title:\nid: 1\n", undefined],
    ["title: ''\n", undefined],
    ["title: [a, b]\n", undefined],
    ["id: 1\n", undefined],
    ["  title: nested\n", undefined],
    ["", undefined],
  ])("%j → %j", (content, expected) => {
    expect(ruleTitle(content)).toBe(expected);
  });
});
