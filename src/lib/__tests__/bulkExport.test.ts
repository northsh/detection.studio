import { describe, expect, it } from "vitest";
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
    expect(JSON.parse(combinedFile(json, queryKind("lucene", "dsl_lucene", "{")))).toEqual([{ q: 1 }, { q: 2 }, { q: 3 }]);
    const nd: BulkResult[] = [
      { name: "a", query: '{"q": 1}' },
      { name: "b", query: '{"q": 2}\n{"q": 3}' },
    ];
    expect(combinedFile(nd, queryKind("esql", "kibana_ndjson"))).toBe('{"q":1}\n{"q":2}\n{"q":3}\n');
  });

  it("zips one file per rule with a README", async () => {
    const blob = await zipQueries(
      [...results, { name: "whoami", query: "dup" }],
      queryKind("splunk", "default"),
      { siemName: "Splunk", format: "default" },
    );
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
