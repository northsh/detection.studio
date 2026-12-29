/**
 * Hints on a converted query: the part a search tool would guess wrong, and
 * the pipeline that settles it. Each one is a strong recommendation, read off
 * what the backends write when no pipeline says otherwise. Leading wildcards
 * get none, for most SigmaHQ rules on a process path have one.
 */
import { Token } from "prism-code-editor/prism";
import { fieldPattern } from "@/lib/outputFields";
import { ruleContext, type RuleContext } from "@/templates/pipelines/catalog";

type TokenStream = (string | Token)[];

/** Token type of a marked stretch. Its alias, `ds-hint-<id>`, names the hint. */
export const HINT_TOKEN = "ds-hint";

/** `example` adds a pipeline file from the catalogue, `builtin` picks one of pySigma's */
export type HintFix = { type: "example"; id: string; label: string } | { type: "builtin"; name: string; label: string };

export interface QueryHint {
  id: string;
  /** The part of the query it is about */
  start: number;
  end: number;
  title: string;
  text: string;
  fix?: HintFix;
  /** Handbook page */
  href: string;
}

export interface HintInput {
  siem: string;
  format: string;
  query: string;
  /** The rule's YAML */
  rule?: string | null;
  /** pySigma's pipelines in use */
  builtin: string[];
  /** Contents of the workspace's own pipelines that are switched on */
  pipelines: string[];
  /** Names the rule's fields have in the query */
  fields: string[];
}

const ELASTIC = ["esql", "eql", "lucene", "opensearch"];
const ECS: Record<string, string> = { windows: "ecs_windows", kubernetes: "ecs_kubernetes", zeek: "ecs_zeek_beats" };
/** Categories that both Defender's and Falcon's pipelines know */
const ENDPOINT = ["process_creation", "network_connection", "image_load"];
const RENAMES = /type:\s*["']?field_name_(?:mapping|prefix|transform)/;

type Found = Omit<QueryHint, "start" | "end">;

/** Where the events come from, when the query leaves it to a default */
function source(siem: string, query: string, ctx: RuleContext): (Found & { at: RegExp }) | undefined {
  switch (siem) {
    case "splunk":
      // A generating command or a macro names its own source
      if (/^\s*\||`|\b(?:index|eventtype|tag)\s*(?:=|IN\b)/i.test(query)) return;
      return {
        id: "splunk-index",
        at: /^[^\s=]+/,
        title: "No index or sourcetype",
        text: "Splunk searches the default indexes of whoever runs this. Name the index and sourcetype to find the right events faster.",
        fix: { type: "example", id: "splunk-index", label: "Add index and sourcetype" },
        href: "/docs/splunk#one-macro-per-log-source",
      };
    case "esql":
      return {
        id: "esql-source",
        at: /\bfrom \*/i,
        title: "Reads every index",
        text: "FROM * scans all the data you can read. Name the data stream that holds these events.",
        fix: { type: "example", id: "elastic-index", label: "Add an index pattern" },
        href: "/docs/elastic#shipping-sigma-rules",
      };
    case "kusto": {
      // A query on a table starts with its name and a pipe
      if (/^\s*(?:[A-Za-z_]\w*(?:\([^)]*\))?\s*\||(?:union|let|search)\b)/.test(query)) return;
      const { product, category, service } = ctx.logsource;
      const defender = product === "windows" && ENDPOINT.includes(category ?? "");
      const security = product === "windows" && service === "security";
      return {
        id: "kusto-table",
        at: /^\S+/,
        title: "No table",
        text: "KQL needs a table to read from, so this doesn't run yet.",
        fix: defender
          ? { type: "builtin", name: "microsoft_xdr", label: "Use Defender XDR tables" }
          : security
            ? { type: "builtin", name: "azure_monitor", label: "Use Sentinel's SecurityEvent" }
            : undefined,
        href: defender ? "/docs/defender" : "/docs/sentinel",
      };
    }
    case "loki":
      return {
        id: "loki-stream",
        at: /\{job=~(?:"\.\+"|"eventlog\|winlog\|windows\|fluentbit\.\*")\}/,
        title: "Guessed log stream",
        text: "This job label is the converter's default. Select the stream by the labels you give these logs.",
        fix: { type: "example", id: "loki-stream", label: "Choose the stream" },
        href: "/docs/loki#mapping-log-sources-to-streams",
      };
    case "sqlite":
    case "clickhouse":
    case "athena":
      return {
        id: "sql-table",
        at: siem === "athena" ? /<TABLE>/ : /\bFROM logs\b/,
        title: siem === "athena" ? "No table" : "Default table name",
        text: siem === "athena" ? "Put your table's name here, or the query fails." : "The converter calls the table logs. Use the name of yours.",
        fix: { type: "example", id: "sql-table", label: "Name your table" },
        href: siem === "sqlite" ? "/docs/sqlite#the-table-comes-first" : "/docs/datalake",
      };
  }
}

/** The pipeline that knows the tool's names for the rule's fields */
function fieldNames(siem: string, ctx: RuleContext): Found | undefined {
  const { product = "", category = "" } = ctx.logsource;
  if (ELASTIC.includes(siem) && ECS[product])
    return {
      id: "elastic-fields",
      title: "Sigma's field names",
      text: "Elastic's integrations store these events under ECS names, such as process.command_line. A search on Sigma's names finds nothing there.",
      fix: { type: "builtin", name: ECS[product], label: "Use ECS field names" },
      href: "/docs/data-quality/field-mapping",
    };
  if (siem === "log_scale" && product === "windows" && ENDPOINT.includes(category))
    return {
      id: "falcon-fields",
      title: "Sigma's field names",
      text: "Falcon names its events and fields differently, such as ImageFileName for Image.",
      fix: { type: "builtin", name: "crowdstrike_falcon", label: "Use Falcon field names" },
      href: "/docs/crowdstrike#converting-with-the-falcon-pipeline",
    };
}

const FIXED_WINDOW: Record<string, RegExp> = {
  splunk: /\bbin _time span=\w+/,
  esql: /\bdate_trunc\([^)]*\)/,
  log_scale: /\bbucket\(span=\w+/,
};

export function queryHints({ siem, format, query, rule, builtin, pipelines, fields }: HintInput): QueryHint[] {
  // Other formats write a whole rule or file, with its own place for the index
  if (format !== "default" || !query.trim()) return [];
  const ctx = ruleContext(rule);
  const out: QueryHint[] = [];
  const add = (hint: Found, at: RegExp) => {
    const match = at.exec(query);
    if (match) out.push({ ...hint, start: match.index, end: match.index + match[0].length });
  };

  const from = source(siem, query, ctx);
  if (from) {
    const { at, ...hint } = from;
    add(hint, at);
  }

  const names = !builtin.length && !pipelines.some((yaml) => RENAMES.test(yaml)) && fieldNames(siem, ctx);
  const field = fieldPattern(fields);
  if (names && field) add(names, field);

  if (FIXED_WINDOW[siem])
    add(
      {
        id: "fixed-window",
        title: "Fixed time windows",
        text: "The clock decides where a window starts. A burst across two windows is counted in halves, and each can stay under the threshold.",
        href: "/docs/correlation#windows-and-thresholds",
      },
      FIXED_WINDOW[siem],
    );
  return out;
}

/** Wrap a stretch of the text in hint tokens, in place, whatever tokens it runs across. */
export function markHints(tokens: TokenStream, hints: Pick<QueryHint, "id" | "start" | "end">[]): void {
  const cut = (text: string, at: number): TokenStream | null => {
    const parts: TokenStream = [];
    let last = 0;
    for (const { id, start, end } of [...hints].sort((a, b) => a.start - b.start)) {
      const from = Math.max(start - at, last);
      const to = Math.min(end - at, text.length);
      if (from >= to) continue;
      if (from > last) parts.push(text.slice(last, from));
      parts.push(new Token(HINT_TOKEN, text.slice(from, to), text.slice(from, to), `${HINT_TOKEN}-${id}`));
      last = to;
    }
    if (!parts.length) return null;
    if (last < text.length) parts.push(text.slice(last));
    return parts;
  };
  const walk = (stream: TokenStream, at: number): number => {
    for (let i = 0; i < stream.length; i++) {
      const token = stream[i];
      if (typeof token === "string") {
        const parts = cut(token, at);
        if (parts) {
          stream.splice(i, 1, ...parts);
          i += parts.length - 1;
        }
        at += token.length;
      } else if (typeof token.content === "string") {
        const { length } = token.content;
        token.content = cut(token.content, at) ?? token.content;
        at += length;
      } else at = walk(token.content, at);
    }
    return at;
  };
  walk(tokens, 0);
}
