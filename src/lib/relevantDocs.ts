/**
 * Which docs pages are worth a look for what is open in the studio: the
 * selected target's track, topics the rule touches (correlations, encoded
 * values, CIDR ranges...), and pipelines or filters in the workspace. A
 * workspace opened from a docs example leads with the page it came from.
 * Returns docs paths (as routed under /docs), most relevant first.
 */

export interface StudioContext {
  /** The selected target id, e.g. "splunk" or "kusto" */
  siem?: string;
  /** The selected built-in pipelines, e.g. ["sentinel_asim"] */
  pipelines?: string[];
  /** The active rule's YAML */
  rule?: string;
  hasPipelines?: boolean;
  hasFilters?: boolean;
  /** The docs page the workspace came from, "deeper/dcsync#allow-named-accounts" */
  origin?: string;
}

/** A target's own track, first page first */
const TRACKS: [RegExp, string[]][] = [
  [/^splunk/, ["splunk", "splunk/tuning"]],
  [/^(esql|lucene|eql|opensearch)$/, ["elastic", "elastic/tuning"]],
  [/^loki$/, ["loki"]],
  [/^sqlite$/, ["sqlite"]],
  [/^kusto$/, ["defender", "sentinel"]],
  [/^cloudflare$/, ["edge/cloudflare"]],
  [/^log_scale$/, ["crowdstrike"]],
  [/^secops$/, ["secops"]],
  [/^sentinel_one(_pq)?$/, ["sentinelone"]],
  [/^(athena|databricks|clickhouse)$/, ["datalake", "sources"]],
];

/** Kusto pipelines that write for Sentinel's tables, not Defender's */
const SENTINEL_PIPELINES = new Set(["sentinel_asim", "azure_monitor"]);

/** Topics a rule touches, by what its YAML contains */
const TOPICS: [RegExp, string][] = [
  [/^\s*correlation\s*:/m, "deeper/spraying"],
  [/\|\s*(base64offset|base64|wide|utf16)/, "deeper/encoded"],
  [/\|\s*cidr/, "deeper/egress"],
  [/category\s*:\s*webserver/, "edge/cloudflare"],
  [/product\s*:\s*aws/, "sources"],
  [/service\s*:\s*security\b/, "deeper/spraying"],
  [/product\s*:\s*linux\b/, "loki"],
  [/\|\s*windash/, "deeper/windash"],
  [/\|\s*re\b/, "deeper/obfuscation"],
  [/OriginalFileName/, "deeper/renamed"],
  [/ParentImage/, "deeper/masquerading"],
  [/category\s*:\s*process_creation/, "deeper/renamed"],
];

export function relevantDocs(ctx: StudioContext, exists: (path: string) => boolean, limit = 5): string[] {
  const picks: string[] = [];
  const add = (path: string) => {
    if (picks.length < limit && exists(path) && !picks.includes(path)) picks.push(path);
  };

  if (ctx.origin) add(ctx.origin.split("#")[0]);
  let track = TRACKS.find(([re]) => ctx.siem && re.test(ctx.siem))?.[1] ?? [];
  // Kusto queries for Sentinel tables lead with the Sentinel page
  if (ctx.siem === "kusto" && ctx.pipelines?.some((p) => SENTINEL_PIPELINES.has(p))) track = ["sentinel", "defender"];
  // The track's first two pages lead; its others fill in at the end
  track.slice(0, 2).forEach(add);
  if (ctx.rule) for (const [re, path] of TOPICS) if (re.test(ctx.rule)) add(path);
  if (ctx.hasFilters) add("pipelines/filters");
  if (ctx.hasPipelines) add("pipelines");
  track.slice(2).forEach(add);
  for (const path of ["first-rule", "ci", "method"]) add(path);
  return picks;
}
