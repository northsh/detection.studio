/**
 * The platforms of the docs: the page header shows the logos of those a page
 * applies to (src/docs/pagePlatforms.ts), each linking to the platform guide.
 * Query languages fold into their platform (ES|QL, EQL and Lucene are Elastic),
 * and KQL splits by pipeline between Defender and Sentinel.
 */
import { parseTarget } from "@/lib/docsTarget";
import { PAGE_PLATFORMS } from "@/docs/pagePlatforms";

export interface DocsPlatform {
  id: string;
  name: string;
  /** An icon key from src/docs/icons.ts */
  icon: string;
  url: string;
}

export const PLATFORMS: DocsPlatform[] = [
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

export interface PageApplicability {
  platforms: DocsPlatform[];
  /** True when the page applies to every SIEM, which the header says in words */
  every: boolean;
  why: string;
}

/** The platforms a docs page applies to, or undefined for a page about none in particular */
export function applicabilityOf(path: string): PageApplicability | undefined {
  const entry = PAGE_PLATFORMS[path];
  if (!entry) return undefined;
  const every = entry.platforms === "all";
  const ids = new Set<string>(every ? PLATFORMS.map((p) => p.id).filter((id) => id !== "cloudflare") : entry.platforms);
  return { platforms: PLATFORMS.filter((p) => ids.has(p.id)), every, why: entry.why };
}
