import { describe, expect, test } from "bun:test";
import { Token } from "prism-code-editor/prism";
import { supportedSiems } from "@/types/SIEMs";
import { findExample, renderPipelineExample } from "@/templates/pipelines/catalog";
import { RULE_TEMPLATES } from "@/templates/ruleTemplates";
import { markHints, queryHints, type HintInput } from "../queryHints";
import queries from "./fixtures/queries.json";

const rule = RULE_TEMPLATES.find((t) => t.id === "windows_download")!.content("");
const FIELDS: Record<string, string[]> = { rule: ["CommandLine", "Image", "ParentImage"], corr: ["EventID"] };

function hints(key: keyof typeof queries, more: Partial<HintInput> = {}) {
  const [siem, kind, state] = key.split(" ");
  return queryHints({
    siem,
    format: "default",
    query: queries[key],
    rule,
    builtin: state === "fixed" ? ["one"] : [],
    pipelines: [],
    fields: FIELDS[kind],
    ...more,
  });
}
const marked = (key: keyof typeof queries) => hints(key).map((h) => `${h.id}: ${queries[key].slice(h.start, h.end)}`);

describe("queryHints", () => {
  test("names what a query without a pipeline leaves open", () => {
    expect(marked("splunk rule bare")).toEqual(["splunk-index: (Image"]);
    expect(marked("esql rule bare")).toEqual(["esql-source: from *", "elastic-fields: Image"]);
    expect(marked("eql rule bare")).toEqual(["elastic-fields: Image"]);
    expect(marked("opensearch rule bare")).toEqual(["elastic-fields: Image"]);
    expect(marked("kusto rule bare")).toEqual(["kusto-table: (((Image"]);
    expect(marked("loki rule bare")).toEqual(['loki-stream: {job=~"eventlog|winlog|windows|fluentbit.*"}']);
    expect(marked("sqlite rule bare")).toEqual(["sql-table: FROM logs"]);
    expect(marked("clickhouse corr bare")).toEqual(["sql-table: FROM logs"]);
    expect(marked("athena rule bare")).toEqual(["sql-table: <TABLE>"]);
    expect(marked("log_scale rule bare")).toEqual(["falcon-fields: Image"]);
  });

  test("points out fixed windows", () => {
    expect(marked("splunk corr bare")).toEqual(["splunk-index: EventID", "fixed-window: bin _time span=5m"]);
    expect(marked("esql corr bare")).toContain("fixed-window: date_trunc(5minutes, @timestamp)");
    expect(marked("log_scale corr bare")).toContain("fixed-window: bucket(span=5m");
    expect(marked("eql corr bare")).not.toContain("fixed-window");
  });

  test("goes away with the pipeline it offers", () => {
    expect(marked("esql rule fixed")).toEqual(["esql-source: from *"]);
    expect(marked("lucene rule fixed")).toEqual([]);
    expect(marked("kusto rule fixed")).toEqual([]);
  });

  test("stays quiet once the query names its source", () => {
    const splunk = (query: string) => hints("splunk rule bare", { query });
    expect(splunk("index=windows EventID=4625")).toEqual([]);
    expect(splunk("`sysmon` EventID=1")).toEqual([]);
    expect(splunk('| tstats count from datamodel=Endpoint.Processes where Processes.process="*x*"')).toEqual([]);
    expect(hints("esql rule bare", { query: "from logs-* | where a == 1", fields: [] })).toEqual([]);
    expect(hints("kusto rule bare", { query: 'SecurityEvent | where Process == "a"' })).toEqual([]);
    expect(hints("kusto rule bare", { query: 'EventID == 4625 and CommandLine contains "a | b"' })).toHaveLength(1);
  });

  test("leaves field names to a pipeline file that renames them, and other formats alone", () => {
    const own = "transformations:\n  - id: a\n    type: field_name_mapping\n";
    expect(hints("lucene rule bare", { pipelines: [own] })).toEqual([]);
    expect(hints("splunk rule bare", { format: "savedsearches" })).toEqual([]);
  });

  test("offers pipelines and tools that exist", () => {
    const siems = supportedSiems.map((s) => s.id as string);
    for (const key of Object.keys(queries) as (keyof typeof queries)[]) {
      if (key.startsWith("_")) continue;
      expect(siems).toContain(key.split(" ")[0]);
      for (const { fix } of hints(key))
        if (fix?.type === "example") expect(renderPipelineExample(findExample(fix.id)!, rule, key.split(" ")[0])).toContain("name:");
    }
  });
});

test("markHints marks a stretch that runs across tokens and keeps the text", () => {
  const text = (stream: (string | Token)[]): string =>
    stream.map((t) => (typeof t === "string" ? t : typeof t.content === "string" ? t.content : text(t.content))).join("");
  const tokens = ["(", new Token("ds-field", "Image", "Image"), " IN ", new Token("string", '"a"', '"a"')];
  markHints(tokens, [{ id: "x", start: 0, end: 6 }]);
  expect(text(tokens)).toBe('(Image IN "a"');
  expect(JSON.stringify(tokens).match(/"ds-hint"/g)).toHaveLength(2);
});
