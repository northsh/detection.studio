import { queryLanguageFor } from "@/lib/queryLanguages";

const SQL_SIEMS = new Set(["sqlite", "athena", "clickhouse", "databricks", "openobserve", "surreal_ql"]);

/**
 * The highlighter for a converted query. Formats such as Kibana NDJSON, Elastic
 * DSL or Splunk savedsearches are not queries in the SIEM's own language.
 */
export function outputLanguageOf(siem: string, format: string, text: string): string {
  const query = text.trimStart();
  // A stanza's [name] stands on a line of its own, which a JSON list does not
  if (format === "savedsearches" || /^\[[^\]"'{[]+\]\s*$/.test(query.split("\n")[0])) return "ini";
  if (/^[[{]/.test(query)) return "json";
  if (/^(---|[\w-]+:\s)/.test(query) && format !== "default") return "yaml";
  if (SQL_SIEMS.has(siem) || /^SELECT\s/i.test(query)) return "sql";
  if (siem === "kusto") return "kusto";
  return queryLanguageFor(siem, format) ?? "splunk-spl";
}
