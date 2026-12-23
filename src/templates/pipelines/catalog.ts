/**
 * Example processing pipelines offered by "New → Sigma Pipeline".
 *
 * Each example is generated from the rule that is open when it is created: it
 * scopes itself to that rule's log source and maps the fields that rule uses,
 * so the result changes the converted query straight away.
 *
 * Examples without `siems` are generic and offered for every SIEM. Examples
 * with `siems` only make sense for those backends; the pipelines they produce
 * carry `allowed_backends`, so they stop applying when another SIEM is picked
 * instead of corrupting its query.
 *
 * Everything here must stay valid for both engines a pipeline file is handed
 * to: pySigma (conversion, all stacks) and rsigma (sample-data evaluation).
 * rsigma rejects unknown transformation types and unknown keys on a
 * transformation, but ignores top-level keys it does not know, such as
 * `postprocessing` and `allowed_backends`.
 */
import * as yaml from "js-yaml";
import { DEFAULT_SIGMA_TARGETS } from "@northsh/pysigma-node/targets";
import { parseFirstYamlDocument } from "@/templates/template_utils";
import {
  DEFENDER_FIELDS,
  DEFENDER_TABLES,
  ECS_FIELDS,
  SENTINEL_SECURITY_EVENT_FIELDS,
  SPLUNK_CIM_FIELDS,
  SYSMON_EVENT_IDS,
  snakeCase,
} from "@/templates/pipelines/fieldMaps";

export interface RuleContext {
  title: string;
  logsource: { category?: string; product?: string; service?: string };
  /** Field names used in the rule's detection, without modifiers, in order of use. */
  fields: string[];
  /**
   * Fields that make up a whole detection map on their own. Dropping one would
   * leave an empty selection, which rsigma rejects.
   */
  standalone: string[];
}

export interface PipelineDocument {
  name: string;
  priority: number;
  allowed_backends?: string[];
  vars?: Record<string, unknown>;
  transformations?: Record<string, unknown>[];
  postprocessing?: Record<string, unknown>[];
}

export interface PipelineExample {
  id: string;
  title: string;
  description: string;
  /** SIEM ids this example is written for. Omit for a generic example. */
  siems?: readonly string[];
  /** Uses a transformation the legacy pySigma 0.11 stack lacks. */
  modernOnly?: boolean;
  /** Names host log fields (EventID, Computer) or new ones, which a backend with a fixed field list rejects. */
  hostFields?: boolean;
  build(ctx: RuleContext, siem: string): PipelineDocument;
}

export const DOCS_URL = "https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html";

const DEFAULT_CONTEXT: RuleContext = {
  title: "Example rule",
  logsource: { category: "process_creation", product: "windows" },
  fields: ["Image", "CommandLine"],
  standalone: [],
};

const IGNORED_DETECTION_KEYS = new Set(["condition", "timeframe"]);

function collectFields(value: unknown, out: string[], standalone: string[]) {
  if (Array.isArray(value)) {
    value.forEach((v) => collectFields(v, out, standalone));
    return;
  }
  if (!value || typeof value !== "object") return;
  const keys = Object.keys(value);
  for (const key of keys) {
    const field = key.split("|")[0].trim();
    if (field && !out.includes(field)) out.push(field);
    if (field && keys.length === 1 && !standalone.includes(field)) standalone.push(field);
  }
}

/** Read what the examples need from a (possibly half-edited) rule. */
export function ruleContext(content?: string | null): RuleContext {
  const rule = content ? parseFirstYamlDocument(content) : {};
  const ls = rule.logsource && typeof rule.logsource === "object" ? rule.logsource : {};
  const logsource: RuleContext["logsource"] = {};
  for (const key of ["category", "product", "service"] as const) {
    if (typeof ls[key] === "string" && ls[key]) logsource[key] = ls[key];
  }

  const fields: string[] = [];
  const standalone: string[] = [];
  const detection = rule.detection && typeof rule.detection === "object" ? rule.detection : {};
  for (const [name, item] of Object.entries(detection)) {
    if (!IGNORED_DETECTION_KEYS.has(name)) collectFields(item, fields, standalone);
  }

  if (!Object.keys(logsource).length && !fields.length) return DEFAULT_CONTEXT;

  return {
    title: typeof rule.title === "string" && rule.title ? rule.title : DEFAULT_CONTEXT.title,
    logsource,
    fields: fields.length ? fields : DEFAULT_CONTEXT.fields,
    standalone,
  };
}

// ── helpers ──────────────────────────────────────────────────────────────

/** Restrict an item to rules with the open rule's log source. */
function scope(ctx: RuleContext): { rule_conditions?: Record<string, string>[] } {
  if (!Object.keys(ctx.logsource).length) return {};
  return { rule_conditions: [{ type: "logsource", ...ctx.logsource }] };
}

/** Map the rule's fields through `table`, falling back to the first entries for unmapped rules. */
function mapRuleFields(ctx: RuleContext, table: Record<string, string>): Record<string, string> {
  const mapping: Record<string, string> = {};
  for (const field of ctx.fields) {
    if (table[field] && table[field] !== field) mapping[field] = table[field];
  }
  if (Object.keys(mapping).length) return mapping;
  for (const field of DEFAULT_CONTEXT.fields) mapping[field] = table[field];
  return mapping;
}

/** Up to `n` of the rule's fields, run through an optional mapping. */
function ruleFields(ctx: RuleContext, n = 3, table: Record<string, string> = {}): string[] {
  // EventID only says which event it is, so it makes a poor column or group-by.
  const fields = ctx.fields.filter((f) => f !== "EventID");
  return [...new Set((fields.length ? fields : ctx.fields).map((f) => table[f] ?? f))].slice(0, n);
}

const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_|_$/g, "");

function tableName(ctx: RuleContext): string {
  return slug([ctx.logsource.product, ctx.logsource.service ?? ctx.logsource.category].filter(Boolean).join("_")) || "events";
}

// Fields commonly absent from a SIEM's copy of the data.
const OFTEN_MISSING = ["OriginalFileName", "Hashes", "IntegrityLevel", "Company", "Product", "Description"];

// Fields holding Windows paths.
const PATH_FIELDS = ["Image", "ParentImage", "TargetFilename", "ImageLoaded", "CurrentDirectory", "Device"];

/** Windows event log channels of common Sigma services; Sysmon when there is none. */
const WINDOWS_CHANNELS: Record<string, string> = {
  sysmon: "Microsoft-Windows-Sysmon/Operational",
  security: "Security",
  system: "System",
  application: "Application",
  powershell: "Microsoft-Windows-PowerShell/Operational",
  "powershell-classic": "Windows PowerShell",
};

function windowsChannel(ctx: RuleContext): string {
  const service = ctx.logsource.service;
  return service ? (WINDOWS_CHANNELS[service] ?? service) : WINDOWS_CHANNELS.sysmon;
}

/** Elastic data streams of the Windows channels above. */
const ELASTIC_WINDOWS_STREAMS: Record<string, string> = {
  sysmon: "logs-windows.sysmon_operational-*",
  security: "logs-system.security-*",
  system: "logs-system.system-*",
  application: "logs-system.application-*",
  powershell: "logs-windows.powershell_operational-*",
  "powershell-classic": "logs-windows.powershell-*",
};

/**
 * Falcon event types of Sigma categories, as pySigma's crowdstrike_falcon
 * pipeline maps them. Categories that map to several event types get no filter.
 */
const FALCON_EVENTS: Record<string, string> = {
  process_creation: "ProcessRollup2",
  network_connection: "NetworkConnectIP4",
  dns_query: "DnsRequest",
  image_load: "ClassifiedModuleLoad",
  driver_load: "DriverLoad",
  file_delete: "FileDeleteInfo",
};

const ELASTIC = ["esql", "eql", "lucene", "opensearch"] as const;
const SQL = ["sqlite", "athena", "clickhouse"] as const;

// Defender XDR advanced hunting ------------------------------------------

function defenderTable(ctx: RuleContext): string {
  return DEFENDER_TABLES[ctx.logsource.category ?? ""] ?? "DeviceEvents";
}

/**
 * Rename the rule's fields to Defender's columns. Defender tables have no
 * EventID (the table says what happened), so it is dropped, unless it alone
 * makes up a selection: rsigma rejects the empty selection that would leave.
 */
function defenderFields(ctx: RuleContext): Record<string, unknown>[] {
  const steps: Record<string, unknown>[] = [{ id: "defender_fields", type: "field_name_mapping", mapping: mapRuleFields(ctx, DEFENDER_FIELDS), ...scope(ctx) }];
  if (ctx.fields.includes("EventID") && !ctx.standalone.includes("EventID")) {
    steps.push({
      id: "defender_no_event_id",
      type: "drop_detection_item",
      field_name_conditions: [{ type: "include_fields", fields: ["EventID"] }],
      ...scope(ctx),
    });
  }
  return steps;
}

/** A Defender hunting query: table, time range, the rule, then `after`. */
function defenderQuery(ctx: RuleContext, lookback: string, after: string[]): string {
  return [defenderTable(ctx), `| where Timestamp > ago(${lookback})`, "| where {query}", ...after].join("\n");
}

/** Columns worth returning from a Defender table, the rule's own among them. */
function defenderColumns(ctx: RuleContext, required: string[]): string {
  const network = ctx.logsource.category === "network_connection" || ctx.logsource.category === "dns_query";
  const context = network ? ["RemoteIP", "RemotePort", "RemoteUrl"] : ["AccountName", "InitiatingProcessFileName"];
  return [...new Set([...required, "DeviceName", ...context, ...ruleFields(ctx, 4, DEFENDER_FIELDS)])].join(", ");
}

// ── catalogue ────────────────────────────────────────────────────────────

export const PIPELINE_EXAMPLES: readonly PipelineExample[] = [
  // Generic ---------------------------------------------------------------
  {
    id: "rename-fields",
    title: "Rename fields",
    description: "Map the rule's field names onto your own schema",
    hostFields: true,
    build: (ctx) => ({
      name: "Rename fields",
      priority: 100,
      transformations: [
        {
          id: "rename_fields",
          type: "field_name_mapping",
          mapping: Object.fromEntries(ctx.fields.map((f) => [f, snakeCase(f)])),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "prefix-fields",
    title: "Prefix fields",
    description: "Nest every field under a common path, e.g. winlog.event_data.",
    hostFields: true,
    build: (ctx) => ({
      name: "Prefix fields",
      priority: 100,
      transformations: [
        {
          id: "prefix_fields",
          type: "field_name_prefix",
          prefix: "winlog.event_data.",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "sysmon-logsource",
    title: "Sysmon log source",
    description: "Turn a generic category into Sysmon events with an EventID filter",
    hostFields: true,
    build: (ctx) => {
      const category = ctx.logsource.category && SYSMON_EVENT_IDS[ctx.logsource.category] !== undefined ? ctx.logsource.category : "process_creation";
      return {
        name: "Sysmon log source",
        priority: 10,
        transformations: [
          {
            id: "sysmon_event_id",
            type: "add_condition",
            conditions: { EventID: SYSMON_EVENT_IDS[category] },
            rule_conditions: [{ type: "logsource", category, product: "windows" }],
          },
          {
            id: "sysmon_logsource",
            type: "change_logsource",
            product: "windows",
            service: "sysmon",
            rule_conditions: [{ type: "logsource", category, product: "windows" }],
          },
        ],
      };
    },
  },
  {
    id: "exclude-hosts",
    title: "Exclude noisy hosts",
    description: "Append a negated condition so known hosts never match",
    hostFields: true,
    build: (ctx) => ({
      name: "Exclude noisy hosts",
      priority: 100,
      transformations: [
        {
          id: "exclude_build_servers",
          type: "add_condition",
          negated: true,
          conditions: { Computer: ["BUILD-01", "BUILD-02", "JUMPHOST"] },
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "any-drive",
    title: "Match any drive letter",
    description: "Rewrite C:\\ paths so they match on every drive",
    hostFields: true,
    build: (ctx) => ({
      name: "Match any drive letter",
      priority: 100,
      transformations: [
        {
          id: "any_drive_letter",
          type: "replace_string",
          regex: "^[A-Za-z]:",
          replacement: "*",
          interpret_special: true,
          field_name_conditions: [{ type: "include_fields", fields: PATH_FIELDS }],
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "lowercase-values",
    title: "Lowercase values",
    description: "Lowercase every value for case-sensitive backends",
    modernOnly: true,
    build: (ctx) => ({
      name: "Lowercase values",
      priority: 100,
      transformations: [{ id: "lowercase_values", type: "case", method: "lower", ...scope(ctx) }],
    }),
  },
  {
    id: "placeholders",
    title: "Placeholders",
    description: "Fill %placeholders% used with the |expand modifier",
    build: () => ({
      name: "Placeholders",
      priority: 100,
      vars: {
        admin_users: ["svc_backup", "svc_deploy"],
        domain_controllers: ["DC-01", "DC-02"],
      },
      transformations: [{ id: "expand_placeholders", type: "value_placeholders" }],
    }),
  },
  {
    id: "unsupported-fields",
    title: "Drop or reject fields",
    description: "Drop fields you don't collect, or fail rules that need them",
    build: (ctx) => {
      // Prefer a field the rule uses so the drop shows in the query, but never
      // one that is a selection on its own; reject fields the rule doesn't use
      // so the example converts until the rule starts relying on them.
      const droppable = OFTEN_MISSING.filter((f) => !ctx.standalone.includes(f));
      const drop = droppable.find((f) => ctx.fields.includes(f)) ?? droppable[0];
      const reject = OFTEN_MISSING.filter((f) => f !== drop && !ctx.fields.includes(f)).slice(0, 2);
      return {
        name: "Drop or reject fields",
        priority: 100,
        transformations: [
          {
            id: "drop_uncollected_field",
            type: "drop_detection_item",
            field_name_conditions: [{ type: "include_fields", fields: [drop] }],
            ...scope(ctx),
          },
          {
            id: "reject_unavailable_fields",
            type: "detection_item_failure",
            message: `This SIEM does not have ${reject.join(" or ")}.`,
            field_name_conditions: [{ type: "include_fields", fields: reject }],
          },
        ],
      };
    },
  },

  // Splunk ----------------------------------------------------------------
  {
    id: "splunk-index",
    title: "Index & sourcetype",
    description: "Prefix the search with index= and sourcetype=",
    siems: ["splunk"],
    build: (ctx) => {
      const windows = ctx.logsource.product === "windows";
      const prefix = windows
        ? `index=windows sourcetype="XmlWinEventLog:${windowsChannel(ctx)}"`
        : `index=${slug(ctx.logsource.product ?? "main") || "main"} sourcetype=${tableName(ctx)}`;
      return {
        name: "Splunk index & sourcetype",
        priority: 100,
        postprocessing: [{ id: "splunk_index", type: "simple_template", template: `${prefix} {query}`, ...scope(ctx) }],
      };
    },
  },
  {
    id: "splunk-cim",
    title: "CIM field names",
    description: "Rename fields to the Splunk Common Information Model",
    siems: ["splunk"],
    build: (ctx) => ({
      name: "Splunk CIM field names",
      priority: 100,
      transformations: [
        {
          id: "splunk_cim_fields",
          type: "field_name_mapping",
          mapping: mapRuleFields(ctx, SPLUNK_CIM_FIELDS),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "splunk-stats",
    title: "Stats by host",
    description: "Roll matches up with | stats count, first and last seen",
    siems: ["splunk"],
    build: (ctx) => ({
      name: "Splunk stats",
      priority: 100,
      postprocessing: [
        {
          id: "splunk_stats",
          type: "simple_template",
          template: [
            "{query}",
            `| stats count min(_time) as first_seen max(_time) as last_seen values(${ruleFields(ctx, 1)[0]}) as ${snakeCase(ruleFields(ctx, 1)[0])} by host`,
            "| convert ctime(first_seen) ctime(last_seen)",
          ].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "splunk-eval-table",
    title: "Eval & table",
    description: "Tag results with | eval and pick columns with | table",
    siems: ["splunk"],
    build: (ctx) => ({
      name: "Splunk eval & table",
      priority: 100,
      postprocessing: [
        {
          id: "splunk_eval_table",
          type: "simple_template",
          template: [
            "{query}",
            '| eval sigma_rule="{rule.title}", sigma_level="{rule.level}"',
            `| table _time host ${ruleFields(ctx, 4).join(" ")} sigma_rule sigma_level`,
          ].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "splunk-lookup",
    title: "Allowlist lookup",
    description: "Drop known-good results with a | lookup against a CSV",
    siems: ["splunk"],
    build: (ctx) => {
      const field = ruleFields(ctx, 1)[0];
      return {
        name: "Splunk allowlist lookup",
        priority: 100,
        postprocessing: [
          {
            id: "splunk_allowlist",
            type: "simple_template",
            template: ["{query}", `| lookup sigma_allowlist.csv ${field} OUTPUT allowed`, "| where isnull(allowed)"].join("\n"),
            ...scope(ctx),
          },
        ],
      };
    },
  },

  {
    id: "splunk-index-time",
    title: "Index-time window",
    description: "Search by _index_earliest and sort by _indextime, for late events",
    siems: ["splunk"],
    build: (ctx) => ({
      name: "Splunk index-time window",
      priority: 100,
      // Scheduled searches miss events that arrive late when they search by
      // event time (_time). Searching by index time catches each event once,
      // in the run after it was indexed; earliest= still bounds _time so the
      // search stays fast. Match index_earliest to the schedule.
      vars: { earliest: "-24h", index_earliest: "-15m@m", index_latest: "@m" },
      postprocessing: [
        {
          id: "splunk_index_time",
          type: "simple_template",
          template: [
            "earliest={pipeline.vars[earliest]} _index_earliest={pipeline.vars[index_earliest]} _index_latest={pipeline.vars[index_latest]} {query}",
            '| eval index_time=strftime(_indextime, "%F %T"), index_lag_seconds=_indextime-_time',
            "| sort 0 - _indextime",
          ].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "splunk-timechart",
    title: "Timechart by host",
    description: "Chart matches per hour with | timechart count by host",
    siems: ["splunk"],
    build: (ctx) => ({
      name: "Splunk timechart",
      priority: 100,
      postprocessing: [
        {
          id: "splunk_timechart",
          type: "simple_template",
          template: ["{query}", "| timechart span=1h count by host limit=10 useother=true"].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "splunk-rare",
    title: "Rare values (stacking)",
    description: "Count hosts per value and keep the rare ones, rarest first",
    siems: ["splunk"],
    build: (ctx) => {
      const field = ruleFields(ctx, 1)[0];
      return {
        name: "Splunk rare values",
        priority: 100,
        postprocessing: [
          {
            id: "splunk_rare",
            type: "simple_template",
            template: ["{query}", `| stats count dc(host) as hosts values(host) as host_list by ${field}`, "| where hosts <= 3", "| sort 0 hosts count"].join(
              "\n",
            ),
            ...scope(ctx),
          },
        ],
      };
    },
  },

  // Elastic ---------------------------------------------------------------
  {
    id: "elastic-index",
    title: "Index pattern",
    description: "Query a data stream instead of FROM *",
    siems: ["esql"],
    build: (ctx) => ({
      name: "ES|QL index pattern",
      priority: 100,
      transformations: [
        {
          id: "elastic_index",
          type: "set_state",
          key: "index",
          val:
            ctx.logsource.product === "windows"
              ? (ELASTIC_WINDOWS_STREAMS[ctx.logsource.service ?? "sysmon"] ?? `logs-${tableName(ctx)}-*`)
              : `logs-${tableName(ctx)}-*`,
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "elastic-ecs",
    title: "ECS field names",
    description: "Rename fields to the Elastic Common Schema",
    siems: ELASTIC,
    build: (ctx) => ({
      name: "ECS field names",
      priority: 100,
      transformations: [{ id: "ecs_fields", type: "field_name_mapping", mapping: mapRuleFields(ctx, ECS_FIELDS), ...scope(ctx) }],
    }),
  },
  {
    id: "esql-stats",
    title: "STATS by host",
    description: "Aggregate matches with STATS … BY host.name",
    siems: ["esql"],
    build: (ctx) => ({
      name: "ES|QL stats",
      priority: 100,
      postprocessing: [
        {
          id: "esql_stats",
          type: "simple_template",
          template: ["{query}", "| STATS events = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name", "| SORT events DESC"].join(
            "\n",
          ),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "esql-keep",
    title: "KEEP columns",
    description: "Return only the columns you need, newest first",
    siems: ["esql"],
    build: (ctx) => ({
      name: "ES|QL keep columns",
      priority: 100,
      postprocessing: [
        {
          id: "esql_keep",
          type: "simple_template",
          template: ["{query}", `| KEEP @timestamp, host.name, ${ruleFields(ctx, 4).join(", ")}`, "| SORT @timestamp DESC", "| LIMIT 100"].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "esql-relative-time",
    title: "Relative time range",
    description: "Only search recent events: WHERE @timestamp >= NOW() - 24 hours, right after FROM",
    siems: ["esql"],
    build: (ctx) => ({
      name: "ES|QL relative time range",
      priority: 100,
      postprocessing: [
        {
          // The time range goes first, straight after FROM, ahead of the
          // rule's own WHERE. Change "24 hours" to any ES|QL time span.
          id: "esql_relative_time",
          type: "replace",
          pattern: "^(from [^|]*?)\\s*\\|\\s*where ",
          replacement: "\\1\n| WHERE @timestamp >= NOW() - 24 hours\n| where ",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "esql-bucket",
    title: "Count per hour (BUCKET)",
    description: "STATS COUNT(*) BY BUCKET(@timestamp, 1 hour), host.name",
    siems: ["esql"],
    build: (ctx) => ({
      name: "ES|QL count per hour",
      priority: 100,
      postprocessing: [
        {
          id: "esql_bucket",
          type: "simple_template",
          template: ["{query}", "| STATS events = COUNT(*) BY hour = BUCKET(@timestamp, 1 hour), host.name", "| SORT hour DESC, events DESC"].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "esql-rare",
    title: "Rare values (stacking)",
    description: "Count distinct hosts per value and keep the rare ones",
    siems: ["esql"],
    build: (ctx) => {
      const field = ruleFields(ctx, 1)[0];
      return {
        name: "ES|QL rare values",
        priority: 100,
        postprocessing: [
          {
            id: "esql_rare",
            type: "simple_template",
            template: [
              "{query}",
              `| STATS hosts = COUNT_DISTINCT(host.name), events = COUNT(*) BY ${field}`,
              "| WHERE hosts <= 3",
              "| SORT hosts ASC, events ASC",
            ].join("\n"),
            ...scope(ctx),
          },
        ],
      };
    },
  },
  {
    id: "lucene-keyword",
    title: "Keyword sub-fields",
    description: "Suffix fields with .keyword for exact, case-sensitive matches",
    siems: ["lucene", "opensearch"],
    build: (ctx) => ({
      name: "Keyword sub-fields",
      priority: 100,
      transformations: [
        {
          id: "keyword_suffix",
          type: "field_name_suffix",
          suffix: ".keyword",
          field_name_conditions: [{ type: "include_fields", fields: ruleFields(ctx, 10) }],
          ...scope(ctx),
        },
      ],
    }),
  },

  // Loki ------------------------------------------------------------------
  {
    id: "loki-stream",
    title: "Stream selector & parser",
    description: "Choose the log stream and LogQL parser per log source",
    siems: ["loki"],
    build: (ctx) => ({
      name: "Loki stream selector",
      priority: 100,
      transformations: [
        {
          id: "loki_stream",
          type: "set_custom_attribute",
          attribute: "logsource_loki_selection",
          value: `{job="${tableName(ctx)}", env="prod"}`,
          ...scope(ctx),
        },
        {
          id: "loki_parser",
          type: "set_custom_attribute",
          attribute: "loki_parser",
          value: "json",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "loki-metric",
    title: "Count over time",
    description: "Turn the log query into a metric query for alerting",
    siems: ["loki"],
    build: (ctx) => ({
      name: "Loki count over time",
      priority: 100,
      postprocessing: [
        {
          id: "loki_count_over_time",
          type: "simple_template",
          template: "sum by (host) (count_over_time({query} [5m])) > 0",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "loki-rate",
    title: "Rate by host",
    description: "Events per second, summed by host: sum by (host) (rate(…[5m]))",
    siems: ["loki"],
    build: (ctx) => ({
      name: "Loki rate by host",
      priority: 100,
      postprocessing: [
        {
          id: "loki_rate",
          type: "simple_template",
          template: "sum by (host) (rate({query} [5m]))",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "loki-topk",
    title: "Top 10 hosts",
    description: "topk(10, …) of the hosts with the most matches in the last hour",
    siems: ["loki"],
    build: (ctx) => ({
      name: "Loki top hosts",
      priority: 100,
      postprocessing: [
        {
          id: "loki_topk",
          type: "simple_template",
          template: "topk(10, sum by (host) (count_over_time({query} [1h])))",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "loki-line-format",
    title: "Line format",
    description: "Show matches as one readable line with | line_format",
    siems: ["loki"],
    build: (ctx) => ({
      name: "Loki line format",
      priority: 100,
      postprocessing: [
        {
          id: "loki_line_format",
          type: "simple_template",
          // Quadrupled braces: Python's format() halves them, leaving LogQL's {{.field}}.
          template: `{query} | line_format "{{{{.host}}}} ${ruleFields(ctx, 2)
            .map((f) => `${f}={{{{.${f}}}}}`)
            .join(" ")}"`,
          ...scope(ctx),
        },
      ],
    }),
  },

  // SQL -------------------------------------------------------------------
  {
    id: "sql-table",
    title: "Table name",
    description: "Query your own table instead of the backend default",
    siems: SQL,
    build: (ctx, siem) => ({
      name: "Table name",
      priority: 100,
      transformations: [
        {
          id: "table_name",
          type: "set_state",
          key: siem === "athena" ? "table_name" : "table",
          val: siem === "athena" ? `security_lake.${tableName(ctx)}` : tableName(ctx),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "athena-backslashes",
    title: "Single backslashes",
    description: "Correct the doubled backslashes that stop exact paths and regexes matching",
    siems: ["athena"],
    build: () => ({
      name: "Athena single backslashes",
      priority: 100,
      postprocessing: [
        {
          id: "single_backslashes",
          type: "template",
          // A pair inside LIKE ... ESCAPE '\' is right. Everywhere else Athena reads both characters.
          template: String.raw`{%- set parts = query.split("'") -%}
{%- for part in parts -%}
  {%- set like = (parts[loop.index] | default("")).startswith(" ESCAPE") -%}
  {{- part if like else part.replace("\\\\", "\\") -}}
  {{- "'" if not loop.last -}}
{%- endfor -%}`,
        },
      ],
    }),
  },
  {
    id: "sql-columns",
    title: "Columns, order & limit",
    description: "Select specific columns, newest first, capped at 100 rows",
    siems: SQL,
    build: (ctx) => ({
      name: "Columns, order & limit",
      priority: 100,
      postprocessing: [
        {
          id: "select_columns",
          type: "replace",
          pattern: "^SELECT \\*",
          replacement: `SELECT timestamp, ${ruleFields(ctx, 4).join(", ")}`,
          ...scope(ctx),
        },
        {
          id: "order_and_limit",
          type: "embed",
          prefix: "",
          suffix: " ORDER BY timestamp DESC LIMIT 100",
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "sql-group-by",
    title: "GROUP BY count",
    description: "Count matches per value with GROUP BY, most frequent first",
    siems: SQL,
    build: (ctx) => {
      const field = ruleFields(ctx, 1)[0];
      return {
        name: "GROUP BY count",
        priority: 100,
        postprocessing: [
          {
            id: "group_by_count",
            type: "replace",
            pattern: "^SELECT \\*",
            replacement: `SELECT ${field}, COUNT(*) AS events`,
            ...scope(ctx),
          },
          { id: "group_by", type: "embed", prefix: "", suffix: ` GROUP BY ${field} ORDER BY events DESC`, ...scope(ctx) },
        ],
      };
    },
  },

  // Kusto -----------------------------------------------------------------
  {
    id: "kusto-hunting",
    title: "Advanced hunting query",
    description: "Defender table, last 7 days, Defender columns and | project, ready for the portal",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "Defender advanced hunting query",
      priority: 100,
      transformations: defenderFields(ctx),
      postprocessing: [
        {
          id: "defender_hunting",
          type: "simple_template",
          template: defenderQuery(ctx, "7d", [`| project ${defenderColumns(ctx, ["Timestamp"])}`, "| order by Timestamp desc"]),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-custom-detection",
    title: "Custom detection rule",
    description: "Returns Timestamp, DeviceId and ReportId, which Defender custom detections require",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "Defender custom detection rule",
      priority: 100,
      transformations: defenderFields(ctx),
      postprocessing: [
        {
          id: "defender_custom_detection",
          type: "simple_template",
          // Run hourly: look back a little further than the frequency
          template: defenderQuery(ctx, "1h", [`| project ${defenderColumns(ctx, ["Timestamp", "DeviceId", "ReportId"])}`]),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-defender",
    title: "Defender XDR table & fields",
    description: "Pick the advanced hunting table and rename fields to match",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "Defender XDR table & fields",
      priority: 100,
      transformations: [
        {
          id: "defender_fields",
          type: "field_name_mapping",
          mapping: mapRuleFields(ctx, DEFENDER_FIELDS),
          ...scope(ctx),
        },
      ],
      postprocessing: [
        {
          id: "defender_table",
          type: "simple_template",
          template: `${DEFENDER_TABLES[ctx.logsource.category ?? ""] ?? "DeviceEvents"}\n| where {query}`,
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-custom-log",
    title: "Custom log table (_s suffix)",
    description: "Query a Sentinel custom log, whose fields end in _s",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "Sentinel custom log",
      priority: 100,
      transformations: [{ id: "custom_log_suffix", type: "field_name_suffix", suffix: "_s", ...scope(ctx) }],
      postprocessing: [
        {
          id: "custom_log_table",
          type: "simple_template",
          template: `${tableName(ctx).replace(/(^|_)([a-z])/g, (_, __, c: string) => c.toUpperCase())}_CL\n| where {query}`,
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-summarize",
    title: "Summarize by device",
    description: "Aggregate matches with | summarize … by DeviceName",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "KQL summarize",
      priority: 100,
      transformations: defenderFields(ctx),
      postprocessing: [
        {
          id: "kql_summarize",
          type: "simple_template",
          template: defenderQuery(ctx, "7d", [
            "| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by DeviceName",
            "| order by Events desc",
          ]),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-device-info",
    title: "Enrich with DeviceInfo",
    description: "Join the device's OS, group and exposure from DeviceInfo",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "Defender DeviceInfo enrichment",
      priority: 100,
      transformations: defenderFields(ctx),
      postprocessing: [
        {
          id: "defender_device_info",
          type: "simple_template",
          template: defenderQuery(ctx, "7d", [
            "| join kind=leftouter (",
            "    DeviceInfo",
            "    | summarize arg_max(Timestamp, OSPlatform, MachineGroup, ExposureLevel, PublicIP) by DeviceId",
            "    | project-away Timestamp",
            ") on DeviceId",
            "| project-away DeviceId1",
          ]),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-bin",
    title: "Count per hour (bin)",
    description: "summarize count() by bin(Timestamp, 1h) and chart it",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "KQL count per hour",
      priority: 100,
      transformations: defenderFields(ctx),
      postprocessing: [
        {
          id: "kql_bin",
          type: "simple_template",
          template: defenderQuery(ctx, "7d", ["| summarize Events = count() by bin(Timestamp, 1h), DeviceName", "| render timechart"]),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "kusto-stacking",
    title: "Rare process stacking",
    description: "Group by parent and process, count devices and keep the rare pairs",
    siems: ["kusto"],
    build: (ctx) => {
      const value = ruleFields(ctx, 1, DEFENDER_FIELDS)[0];
      return {
        name: "KQL rare process stacking",
        priority: 100,
        transformations: defenderFields(ctx),
        postprocessing: [
          {
            id: "kql_stacking",
            type: "simple_template",
            template: defenderQuery(ctx, "30d", [
              `| summarize Events = count(), Devices = dcount(DeviceName), Examples = make_set(${value}, 5) by InitiatingProcessFileName, FileName`,
              "| where Devices <= 3",
              "| order by Devices asc, Events asc",
            ]),
            ...scope(ctx),
          },
        ],
      };
    },
  },
  {
    id: "kusto-sentinel-security-event",
    title: "Sentinel SecurityEvent",
    description: "Windows Security events in Sentinel: SecurityEvent, TimeGenerated and its columns",
    siems: ["kusto"],
    build: (ctx) => ({
      name: "Sentinel SecurityEvent",
      priority: 100,
      transformations: [
        {
          id: "security_event_fields",
          type: "field_name_mapping",
          mapping: mapRuleFields(ctx, SENTINEL_SECURITY_EVENT_FIELDS),
          ...scope(ctx),
        },
      ],
      postprocessing: [
        {
          id: "security_event_table",
          type: "simple_template",
          template: [
            "SecurityEvent",
            "| where TimeGenerated > ago(1d)",
            ...(ctx.logsource.category === "process_creation" ? ["| where EventID == 4688"] : []),
            "| where {query}",
            "| project TimeGenerated, Computer, SubjectUserName, NewProcessName, CommandLine, ParentProcessName",
          ].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },

  // Others ----------------------------------------------------------------
  {
    id: "logscale-groupby",
    title: "Event type & groupBy",
    description: "Filter on #event_simpleName and aggregate with groupBy()",
    siems: ["log_scale"],
    build: (ctx) => ({
      name: "LogScale event type & groupBy",
      priority: 100,
      postprocessing: [
        {
          id: "logscale_groupby",
          type: "simple_template",
          template: [
            ...(FALCON_EVENTS[ctx.logsource.category ?? ""] ? [`#event_simpleName=${FALCON_EVENTS[ctx.logsource.category ?? ""]}`, "| {query}"] : ["{query}"]),
            "| groupBy([ComputerName, UserName], function=count())",
          ].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "victorialogs-stream",
    title: "Stream filter & stats",
    description: "Narrow to a log stream and count hits per host",
    siems: ["victoria_logs"],
    build: (ctx) => ({
      name: "VictoriaLogs stream filter & stats",
      priority: 100,
      postprocessing: [
        {
          id: "victorialogs_stream_stats",
          type: "simple_template",
          // Braces are doubled: the template is a Python format string.
          template: `_stream:{{job="${tableName(ctx)}"}} {query} | stats by (host) count() hits`,
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "logscale-timechart",
    title: "timeChart per hour",
    description: "Chart matches per host with timeChart(span=1h)",
    siems: ["log_scale"],
    build: (ctx) => ({
      name: "LogScale timeChart",
      priority: 100,
      postprocessing: [
        {
          id: "logscale_timechart",
          type: "simple_template",
          template: ["{query}", "| timeChart(ComputerName, span=1h, function=count(), limit=10)"].join("\n"),
          ...scope(ctx),
        },
      ],
    }),
  },
  {
    id: "victorialogs-top",
    title: "Last hour, top hosts",
    description: "_time:1h, then the 10 hosts with the most hits",
    siems: ["victoria_logs"],
    build: (ctx) => ({
      name: "VictoriaLogs top hosts",
      priority: 100,
      postprocessing: [
        {
          id: "victorialogs_top",
          type: "simple_template",
          template: "_time:1h {query} | stats by (host) count() hits | sort by (hits desc) | limit 10",
          ...scope(ctx),
        },
      ],
    }),
  },
];

/** Examples to offer for a SIEM: its own first, then the generic ones. */
export function examplesFor(siem: string | undefined): { specific: PipelineExample[]; generic: PipelineExample[] } {
  // Cloudflare rules read the HTTP request, so the backend knows only http.*, ip.* and the like
  const httpOnly = siem === "cloudflare";
  const legacy = !!siem && DEFAULT_SIGMA_TARGETS.get(siem)?.stack === "legacy";
  return {
    specific: PIPELINE_EXAMPLES.filter((e) => siem && e.siems?.includes(siem)),
    generic: PIPELINE_EXAMPLES.filter((e) => !e.siems && !(legacy && e.modernOnly) && !(httpOnly && e.hostFields)),
  };
}

export function findExample(id: string): PipelineExample | undefined {
  return PIPELINE_EXAMPLES.find((e) => e.id === id);
}

/**
 * Render an example as pipeline YAML for the given rule and SIEM, with a short
 * comment header explaining what it does.
 */
export function renderPipelineExample(example: PipelineExample, ruleContent: string | null | undefined, siem: string): string {
  const ctx = ruleContext(ruleContent);
  const doc = example.build(ctx, siem);
  const ordered: PipelineDocument = {
    name: doc.name,
    priority: doc.priority,
    ...(example.siems ? { allowed_backends: [...example.siems] } : {}),
    ...(doc.vars ? { vars: doc.vars } : {}),
    ...(doc.transformations ? { transformations: doc.transformations } : {}),
    ...(doc.postprocessing ? { postprocessing: doc.postprocessing } : {}),
  };

  const header = [
    `# ${example.title}: ${example.description}.`,
    ...(example.siems ? [`# Only applied when the target is ${example.siems.join(", ")} (allowed_backends).`] : []),
    `# Generated for "${ctx.title}". Pipeline reference: ${DOCS_URL}`,
  ];

  return `${header.join("\n")}\n${yaml.dump(ordered, { lineWidth: -1, noRefs: true })}`;
}
