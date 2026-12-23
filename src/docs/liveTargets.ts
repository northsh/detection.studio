/**
 * The targets a live block shows when its fence names none: the platforms its
 * page applies to (pagePlatforms.ts), each with the pipeline that fits the
 * rule's log source, less those whose backend can't convert the rule.
 *
 * Whether a backend converts a rule depends on the rule's fields, so
 * `bun run docs:targets` runs pySigma over every such block and records the
 * result in liveTargets.json, keyed by the block's content. A unit test fails
 * when a block has no entry.
 *
 * Build and test only: the pages carry the resolved list, so the browser never
 * loads the recorded file.
 */
import { createHash } from "node:crypto";
import recorded from "./liveTargets.json" with { type: "json" };
import { ALL_PLATFORMS, PAGE_PLATFORMS, type PlatformId } from "./pagePlatforms.ts";

/** The parts of a live block that decide what a backend makes of it */
export interface TargetBlock {
  rule: string;
  pipelines: { yaml: string; target?: string }[];
  filters: string[];
}

/** Platform → the first of its specs that converts the block */
export type RecordedTargets = Partial<Record<PlatformId, string>>;

const RECORDED = recorded as Record<string, RecordedTargets>;

const field = (rule: string, key: string) => new RegExp(`^ +${key}: *["']?([^\\s"']+)`, "m").exec(rule)?.[1] ?? "";

/** A key that changes whenever the block's conversion could */
export function blockKey({ rule, pipelines, filters }: TargetBlock): string {
  return createHash("sha256")
    .update(JSON.stringify([rule, pipelines.map((p) => [p.target ?? "", p.yaml]), filters]))
    .digest("hex")
    .slice(0, 12);
}

/** The specs worth trying for a platform, best first. Empty when it doesn't hold the rule's logs. */
export function candidates(platform: PlatformId, block: TargetBlock): string[] {
  const product = field(block.rule, "product");
  const service = field(block.rule, "service");
  const category = field(block.rule, "category");
  switch (platform) {
    case "splunk":
      return ["splunk"];
    case "elastic": {
      const ecs = { windows: "@ecs_windows", kubernetes: "@ecs_kubernetes", zeek: "@ecs_zeek_beats" }[product] ?? "";
      // Lucene searches the whole message, which ES|QL can't do for a keyword rule
      return [`esql${ecs}`, `lucene${ecs}`];
    }
    case "sentinel": {
      // A page that maps the fields itself needs no built-in pipeline
      if (block.pipelines.some((p) => p.target === "kusto")) return ["kusto"];
      // The Entra and Microsoft 365 field names of Sigma rules are the table's own
      if (product === "azure" || product === "m365") return ["kusto"];
      // azure_monitor sends everything to SecurityEvent, which holds the Windows Security log and no other
      const security = product === "windows" && (category === "process_creation" || service === "security");
      return [...(security ? ["kusto@azure_monitor"] : []), "kusto@sentinel_asim"];
    }
    case "defender":
      return ["kusto@microsoft_xdr"];
    case "secops":
      return ["secops@secops_udm"];
    case "crowdstrike":
      return ["log_scale@crowdstrike_falcon"];
    case "sentinelone":
      return ["sentinel_one_pq", "sentinel_one"];
    case "loki":
      // Windows endpoint telemetry rarely goes to Loki
      if (product === "windows") return [];
      return [product === "okta" ? "loki@loki_okta_system_log" : "loki"];
    case "datalake":
      return ["athena"];
    case "sqlite":
      return ["sqlite"];
    case "cloudflare":
      return category === "webserver" ? ["cloudflare"] : [];
  }
}

/** Why a query that converted without an error still can't find anything, or undefined for a usable one */
export function unusable(spec: string, query: string): string | undefined {
  if (!query.trim()) return "the query is empty";
  if (spec === "log_scale@crowdstrike_falcon" && !query.includes("event_simpleName")) return "Falcon has no event for the log source";
  if (spec === "secops@secops_udm" && query.startsWith("() AND")) return "UDM has no event type for the log source";
  // The backend quotes a dotted field name, which KQL reads as text: 'properties.message' =~ "x"
  if (spec.startsWith("kusto") && /'[^'"\s]*\.[^'"\s]*'+ (?:=~|==|in~|contains|startswith|endswith|matches)/.test(query))
    return "it compares a string with a string";
  // The backend doubles every backslash, but only LIKE ... ESCAPE reads a pair as one: = 'c:\\windows' never matches
  if (spec.startsWith("athena") && /\\\\(?=[^']*'(?! ESCAPE))/.test(query)) return "it compares with doubled backslashes";
  if (spec.startsWith("kusto@")) {
    // The backend keeps the wildcard of a pattern ending in \* and compares with the asterisk itself
    if (/(?:contains|startswith|endswith|=~) "(?:[^"\\]|\\.)*\*"/.test(query)) return "it compares with a literal asterisk";
    if (query.includes('NetworkDirection =~ "true"')) return "it compares the direction with true";
  }
  return undefined;
}

/** The platforms a page's blocks show: those of its header, or every SIEM on a page that has none */
export function blockPlatforms(path: string): PlatformId[] {
  const applies = PAGE_PLATFORMS[path]?.platforms ?? "all";
  return applies === "all" ? ALL_PLATFORMS : applies;
}

/** The recorded specs of a block, or undefined when `bun run docs:targets` hasn't seen it */
export const recordedTargets = (block: TargetBlock): RecordedTargets | undefined => RECORDED[blockKey(block)];

/** The target specs of a block whose fence names none, in the order of the page's platforms */
export function defaultTargets(path: string, block: TargetBlock): string[] {
  const known = recordedTargets(block);
  const specs = blockPlatforms(path).flatMap((id) => (known ? (known[id] ?? []) : candidates(id, block).slice(0, 1)));
  if (!specs.length) return ["splunk"];
  // Microsoft's own logs open in KQL, unless the page brings a pipeline for another target
  const microsoft = ["azure", "m365"].includes(field(block.rule, "product")) && block.pipelines.every((p) => !p.target || p.target.startsWith("kusto"));
  const leads = (spec: string) => microsoft && spec.startsWith("kusto");
  return [...specs.filter(leads), ...specs.filter((s) => !leads(s))];
}

/** The page's platforms that hold the block's logs but have no query for it, which the target picker names */
export function missingPlatforms(path: string, block: TargetBlock): PlatformId[] {
  const known = recordedTargets(block);
  return known ? blockPlatforms(path).filter((id) => !known[id] && candidates(id, block).length) : [];
}

/** "/repo/src/docs/pages/deeper/dcsync.md" → "deeper/dcsync" */
export function pagePath(file: string): string {
  return file
    .replace(/\\/g, "/")
    .replace(/^.*\/docs\/pages\//, "")
    .replace(/\.md$/, "")
    .replace(/(^|\/)index$/, "");
}
