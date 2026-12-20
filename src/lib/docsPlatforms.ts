/**
 * The platforms a docs page applies to, from the targets of its live blocks: the
 * page header shows their logos, each linking to the platform guide. Query
 * languages fold into their platform (ES|QL, EQL and Lucene are Elastic), and
 * KQL splits by pipeline between Defender and Sentinel.
 */
import { parseTarget } from "@/lib/docsTarget";

export interface DocsPlatform {
  id: string;
  name: string;
  /** An icon key from src/docs/icons.ts */
  icon: string;
  url: string;
}

const PLATFORMS: DocsPlatform[] = [
  { id: "splunk", name: "Splunk", icon: "splunk", url: "/docs/splunk" },
  { id: "elastic", name: "Elastic", icon: "elastic", url: "/docs/elastic" },
  { id: "sentinel", name: "Microsoft Sentinel", icon: "microsoft", url: "/docs/sentinel" },
  { id: "defender", name: "Microsoft Defender", icon: "defender", url: "/docs/defender" },
  { id: "secops", name: "Google SecOps", icon: "secops", url: "/docs/secops" },
  { id: "crowdstrike", name: "CrowdStrike Falcon", icon: "crowdstrike", url: "/docs/crowdstrike" },
  { id: "sentinelone", name: "SentinelOne", icon: "hunt", url: "/docs/sentinelone" },
  { id: "loki", name: "Grafana Loki", icon: "loki", url: "/docs/loki" },
  { id: "datalake", name: "SQL data lakes", icon: "database", url: "/docs/datalake" },
  { id: "sqlite", name: "SQLite", icon: "sqlite", url: "/docs/sqlite" },
  { id: "cloudflare", name: "Cloudflare WAF", icon: "cloudflare", url: "/docs/edge/cloudflare" },
];

const BY_TARGET: Record<string, string> = {
  splunk: "splunk",
  esql: "elastic",
  eql: "elastic",
  lucene: "elastic",
  secops: "secops",
  log_scale: "crowdstrike",
  sentinel_one: "sentinelone",
  sentinel_one_pq: "sentinelone",
  loki: "loki",
  athena: "datalake",
  databricks: "datalake",
  clickhouse: "datalake",
  sqlite: "sqlite",
  cloudflare: "cloudflare",
};

/** "kusto@microsoft_xdr" → defender, "kusto@sentinel_asim" → sentinel, "esql" → elastic */
export function platformOf(spec: string): DocsPlatform | undefined {
  const { target, pipelines } = parseTarget(spec);
  const id = target === "kusto" ? (pipelines.includes("microsoft_xdr") ? "defender" : "sentinel") : BY_TARGET[target];
  return PLATFORMS.find((p) => p.id === id);
}

/** The platforms of a page's target specs, once each, in sidebar order */
export function platformsFor(specs: string[] = []): DocsPlatform[] {
  const ids = new Set(specs.map((s) => platformOf(s)?.id).filter(Boolean));
  return PLATFORMS.filter((p) => ids.has(p.id));
}
