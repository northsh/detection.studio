/**
 * The query language a reader picked in the docs header, and how a box with
 * several languages follows it. Languages are kept by platform id, as KQL reads
 * different tables in Sentinel and Defender.
 */
import { platformOf } from "./docsPlatforms";

export interface DocsLanguage {
  /** Platform id (src/docs/pagePlatforms.ts) */
  id: string;
  name: string;
  platform: string;
  /** A target spec that carries the platform's logo */
  spec: string;
  /** Matches the tab titles of hand-written queries: "Hand-written: ES|QL" */
  title: RegExp;
}

export const DOCS_LANGUAGES: DocsLanguage[] = [
  { id: "splunk", name: "SPL", platform: "Splunk", spec: "splunk", title: /\bsplunk\b(?!\.)/i },
  { id: "elastic", name: "ES|QL", platform: "Elastic", spec: "esql", title: /ES\|QL|\belastic\b/i },
  { id: "sentinel", name: "KQL", platform: "Microsoft Sentinel", spec: "kusto@sentinel_asim", title: /\bsentinel\b|\bKQL\b/i },
  { id: "defender", name: "KQL", platform: "Microsoft Defender", spec: "kusto@microsoft_xdr", title: /\bdefender\b/i },
  { id: "secops", name: "UDM search", platform: "Google SecOps", spec: "secops", title: /\bsecops\b/i },
  { id: "crowdstrike", name: "CQL", platform: "CrowdStrike Falcon", spec: "log_scale", title: /\b(?:crowdstrike|falcon|logscale)\b/i },
  { id: "sentinelone", name: "PowerQuery", platform: "SentinelOne", spec: "sentinel_one_pq", title: /\bsentinelone\b/i },
  { id: "loki", name: "LogQL", platform: "Grafana Loki", spec: "loki", title: /\bloki\b/i },
  { id: "datalake", name: "SQL", platform: "Data lakes", spec: "athena", title: /\b(?:athena|databricks|clickhouse)\b/i },
  { id: "sqlite", name: "SQL", platform: "SQLite", spec: "sqlite", title: /\bsqlite\b/i },
];

/** The picked language first, then the other product that reads the same one */
const order = (id: string) => (id === "sentinel" ? [id, "defender"] : id === "defender" ? [id, "sentinel"] : [id]);

/** The spec a live box opens on: the page's first unless another one fits the picked language */
export function preferredSpec(specs: string[], language: string): string | undefined {
  for (const id of order(language)) {
    const match = specs.find((spec) => platformOf(spec)?.id === id);
    if (match) return match;
  }
  return specs[0];
}

/** The index of the tab a group of hand-written queries opens on */
export function preferredTab(titles: string[], language: string): number {
  for (const id of order(language)) {
    const pattern = DOCS_LANGUAGES.find((l) => l.id === id)?.title;
    const match = pattern ? titles.findIndex((t) => pattern.test(t)) : -1;
    if (match >= 0) return match;
  }
  return 0;
}
