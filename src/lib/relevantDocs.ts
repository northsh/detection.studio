/**
 * Which docs pages are worth a look for what is open in the studio: the
 * selected target's track, topics the rule touches (correlations, encoded
 * values, CIDR ranges...), and pipelines or filters in the workspace.
 * Returns docs paths (as routed under /docs), most relevant first.
 */

export interface StudioContext {
  /** The selected target id, e.g. "splunk" or "kusto" */
  siem?: string;
  /** The active rule's YAML */
  rule?: string;
  hasPipelines?: boolean;
  hasFilters?: boolean;
}

/** A target's own track, first page first */
const TRACKS: [RegExp, string[]][] = [
  [/^splunk/, ["splunk", "splunk/windows", "splunk/late-events", "splunk/tuning"]],
  [/^(esql|lucene|eql|opensearch)$/, ["elastic", "elastic/agent", "elastic/tuning", "elastic/elastalert"]],
  [/^loki$/, ["loki"]],
  [/^sqlite$/, ["sqlite"]],
  [/^kusto$/, ["defender", "defender/hunting", "sentinel", "sentinel/tuning"]],
  [/^cloudflare$/, ["edge/cloudflare"]],
  [/^athena$/, ["sources/aws"]],
];

/** Topics a rule touches, by what its YAML contains */
const TOPICS: [RegExp, string][] = [
  [/^\s*correlation\s*:/m, "deeper/spraying"],
  [/\|\s*(base64offset|base64|wide|utf16)/, "deeper/encoded"],
  [/\|\s*cidr/, "deeper/egress"],
  [/category\s*:\s*webserver/, "edge/cloudflare"],
  [/product\s*:\s*aws/, "sources/aws"],
  [/\|\s*windash|CommandLine/, "deeper/obfuscation"],
  [/OriginalFileName/, "deeper/renamed"],
  [/category\s*:\s*process_creation/, "deeper/masquerading"],
];

export function relevantDocs(ctx: StudioContext, exists: (path: string) => boolean, limit = 5): string[] {
  const picks: string[] = [];
  const add = (path: string) => {
    if (picks.length < limit && exists(path) && !picks.includes(path)) picks.push(path);
  };

  const track = TRACKS.find(([re]) => ctx.siem && re.test(ctx.siem))?.[1] ?? [];
  // The track's first two pages lead; its others fill in at the end
  track.slice(0, 2).forEach(add);
  if (ctx.rule) for (const [re, path] of TOPICS) if (re.test(ctx.rule)) add(path);
  if (ctx.hasFilters) add("pipelines/filters");
  if (ctx.hasPipelines) add("pipelines");
  track.slice(2).forEach(add);
  for (const path of ["first-rule", "testing", "method"]) add(path);
  return picks;
}
