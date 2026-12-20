/**
 * Highlighting for the query languages that Shiki and Prism don't ship: YARA-L and
 * UDM search (Google SecOps), ES|QL, EQL, Lucene, LogQL, LogScale and SentinelOne's
 * S1QL and PowerQuery. Each language is one small spec, built into a Prism grammar
 * for the Studio and live blocks and a TextMate grammar for the docs' static fences,
 * so a query is coloured the same way in both.
 */

export interface QuerySpec {
  /** Shown above a static fence */
  label: string;
  /** Reserved words, matched case-insensitively when `ignoreCase` is set */
  keywords: string[];
  ignoreCase?: boolean;
  /** Line comment starts, such as "//" or "#" */
  lineComments?: string[];
  blockComments?: boolean;
  /** Strings quoted with these characters */
  quotes?: string[];
  /** `/regex/` literals, with optional trailing flags */
  regexLiterals?: boolean;
  /** Words that sit before an operator, such as `field=` or `field:` */
  fieldBefore?: string;
  /** Pattern for variables, such as `$e` in YARA-L */
  variable?: string;
  /** Operator characters and words, as a regex source */
  operators: string;
  /** A word before `(` is a function */
  functions?: boolean;
  /** Words that name a type or category, such as EQL event categories */
  categories?: string;
}

/** Whole words only: a keyword inside a dotted field name such as `destination.as.number` stays part of the field */
const word = (words: string[]) => `(?<![\\w.])(?:${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})(?![\\w.])`;

export const QUERY_SPECS: Record<string, QuerySpec> = {
  yaral: {
    label: "YARA-L",
    keywords: [
      "rule",
      "meta",
      "events",
      "match",
      "outcome",
      "condition",
      "options",
      "and",
      "or",
      "not",
      "nocase",
      "over",
      "any",
      "all",
      "in",
      "by",
      "before",
      "after",
      "true",
      "false",
      "null",
    ],
    ignoreCase: true,
    lineComments: ["//"],
    blockComments: true,
    quotes: ['"', "`"],
    regexLiterals: true,
    variable: "[$#][A-Za-z_]\\w*",
    fieldBefore: "[A-Za-z_][\\w.]*(?=\\s*(?:!=|=|<|>|\\bin\\b))",
    operators: "!=|<=|>=|=|<|>|:",
    functions: true,
  },
  udm: {
    label: "UDM search",
    keywords: ["and", "or", "not", "nocase", "in", "any", "all", "true", "false", "null"],
    ignoreCase: true,
    lineComments: ["//"],
    blockComments: true,
    quotes: ['"', "`"],
    regexLiterals: true,
    fieldBefore: "[A-Za-z_][\\w.]*(?=\\s*(?:!=|=|<|>))",
    operators: "!=|<=|>=|=|<|>",
    functions: true,
  },
  esql: {
    label: "Elastic ES|QL",
    keywords: [
      "from",
      "where",
      "eval",
      "keep",
      "drop",
      "stats",
      "inlinestats",
      "by",
      "sort",
      "limit",
      "metadata",
      "rename",
      "dissect",
      "grok",
      "enrich",
      "mv_expand",
      "row",
      "show",
      "lookup",
      "join",
      "on",
      "with",
      "as",
      "and",
      "or",
      "not",
      "like",
      "rlike",
      "in",
      "is",
      "null",
      "asc",
      "desc",
      "nulls",
      "first",
      "last",
      "true",
      "false",
    ],
    ignoreCase: true,
    lineComments: ["//"],
    blockComments: true,
    quotes: ['"""', '"'],
    fieldBefore: "[A-Za-z_@][\\w.]*(?=\\s*(?:==|!=|<=|>=|<|>))",
    operators: "\\||==|!=|<=|>=|<|>|=|\\+|-|\\*|/|%",
    functions: true,
  },
  eql: {
    label: "Elastic EQL",
    keywords: [
      "where",
      "sequence",
      "sample",
      "by",
      "with",
      "maxspan",
      "until",
      "runs",
      "and",
      "or",
      "not",
      "in",
      "like",
      "regex",
      "true",
      "false",
      "null",
      "head",
      "tail",
      "filter",
    ],
    lineComments: ["//"],
    blockComments: true,
    quotes: ['"""', '"'],
    fieldBefore: "[A-Za-z_@][\\w.]*(?=\\s*(?:==|!=|<=|>=|<|>|:|\\bin~?|\\blike~?|\\bregex~?))",
    operators: "\\||==|!=|<=|>=|<|>|:|~",
    functions: true,
    categories: "\\b[a-z_]+(?=\\s+where\\b)",
  },
  lucene: {
    label: "Lucene",
    keywords: ["AND", "OR", "NOT", "TO"],
    quotes: ['"'],
    regexLiterals: true,
    fieldBefore: "[A-Za-z_@][\\w.\\\\-]*(?=:)",
    operators: ":|\\*|\\?|~|\\^",
  },
  logql: {
    label: "Grafana LogQL",
    keywords: [
      "json",
      "logfmt",
      "pattern",
      "regexp",
      "unpack",
      "line_format",
      "label_format",
      "drop",
      "keep",
      "decolorize",
      "unwrap",
      "by",
      "without",
      "and",
      "or",
      "unless",
      "offset",
      "bool",
      "on",
      "ignoring",
      "group_left",
      "group_right",
    ],
    lineComments: ["#"],
    quotes: ['"', "`"],
    fieldBefore: "[A-Za-z_][\\w.]*(?=\\s*(?:=~|!~|!=|==|=|<|>))",
    operators: "\\|=|\\|~|!=|!~|=~|==|<=|>=|=|<|>|\\|",
    functions: true,
  },
  logscale: {
    label: "CrowdStrike LogScale",
    keywords: ["and", "or", "not", "true", "false"],
    ignoreCase: true,
    lineComments: ["//"],
    blockComments: true,
    quotes: ['"'],
    regexLiterals: true,
    fieldBefore: "[#@]?[A-Za-z_][\\w.\\[\\]]*(?=\\s*(?:!=|=|<|>|:=))",
    operators: "\\||:=|!=|<=|>=|=|<|>|\\*",
    functions: true,
  },
  s1ql: {
    label: "SentinelOne S1QL",
    keywords: [
      "and",
      "or",
      "not",
      "in",
      "contains",
      "anycase",
      "containscis",
      "startswith",
      "endswith",
      "regexp",
      "exists",
      "is",
      "empty",
      "between",
      "true",
      "false",
    ],
    ignoreCase: true,
    quotes: ['"', "'"],
    fieldBefore: "[A-Za-z_][\\w.]*(?=\\s*(?:!=|=|<|>|\\b(?:in|contains|startswith|endswith|regexp|exists|is)\\b))",
    operators: "!=|<=|>=|=|<|>",
  },
  powerquery: {
    label: "SentinelOne PowerQuery",
    keywords: [
      "and",
      "or",
      "not",
      "in",
      "contains",
      "anycase",
      "matches",
      "startswith",
      "endswith",
      "columns",
      "group",
      "filter",
      "let",
      "sort",
      "limit",
      "by",
      "true",
      "false",
      "null",
    ],
    ignoreCase: true,
    lineComments: ["//"],
    quotes: ['"', "'"],
    fieldBefore: "[A-Za-z_][\\w.]*(?=\\s*(?:!=|==|=|<|>|\\b(?:in|contains|matches|startswith|endswith)\\b))",
    operators: "\\||!=|==|<=|>=|=|<|>|:",
    functions: true,
  },
};

const stringSource = (q: string) => {
  if (q.length > 1) return `${q}[\\s\\S]*?${q}`;
  const e = q === "/" ? "\\/" : q;
  return `${e}(?:\\\\.|[^\\\\\\n${e}])*${e}`;
};

/** The pieces of a spec in token order, shared by both builders */
function parts(spec: QuerySpec) {
  const out: { name: string; source: string; flags?: string }[] = [];
  const comment = [...(spec.lineComments ?? []).map((c) => `${c.replace(/[/*]/g, "\\$&")}.*`), ...(spec.blockComments ? ["/\\*[\\s\\S]*?\\*/"] : [])];
  if (comment.length) out.push({ name: "comment", source: comment.join("|") });
  if (spec.quotes?.length) out.push({ name: "string", source: spec.quotes.map(stringSource).join("|") });
  // A regex literal opens after an operator, a comma, a bracket or the line start, so a division doesn't read as one
  if (spec.regexLiterals) out.push({ name: "regex", source: "(?<=^|[=(,:\\s])/(?:\\\\.|[^\\\\\\n/])+/[a-z]*" });
  if (spec.variable) out.push({ name: "variable", source: spec.variable });
  if (spec.categories) out.push({ name: "class-name", source: spec.categories });
  out.push({ name: "keyword", source: word(spec.keywords), flags: spec.ignoreCase ? "i" : "" });
  if (spec.functions) out.push({ name: "function", source: "\\b[A-Za-z_][\\w.]*(?=\\()" });
  if (spec.fieldBefore) out.push({ name: "property", source: spec.fieldBefore, flags: spec.ignoreCase ? "i" : "" });
  out.push({ name: "number", source: "(?<![\\w.])\\d+(?:\\.\\d+)?(?:[smhdwy]|ms)?(?![\\w.])" });
  out.push({ name: "operator", source: spec.operators, flags: spec.ignoreCase ? "i" : "" });
  // No "." here: the Studio finds field names such as `process.command_line` as one run of text
  out.push({ name: "punctuation", source: "[{}()\\[\\],;]" });
  return out;
}

/** A Prism grammar: token name to pattern, in priority order */
export function prismGrammar(spec: QuerySpec): Record<string, RegExp> {
  return Object.fromEntries(parts(spec).map((p) => [p.name, new RegExp(p.source, p.flags)]));
}

/** TextMate scopes the GitHub themes colour */
const SCOPES: Record<string, string> = {
  comment: "comment.line",
  string: "string.quoted",
  regex: "string.regexp",
  variable: "variable.other",
  "class-name": "entity.name.type",
  keyword: "keyword.control",
  function: "entity.name.function",
  property: "variable.other.property",
  number: "constant.numeric",
  operator: "keyword.operator",
  punctuation: "punctuation",
};

/** A TextMate grammar for Shiki */
export function textmateGrammar(id: string, spec: QuerySpec) {
  return {
    name: id,
    scopeName: `source.${id}`,
    patterns: parts(spec).map((p) => ({ match: (p.flags?.includes("i") ? "(?i)" : "") + p.source, name: `${SCOPES[p.name]}.${id}` })),
    repository: {},
  };
}

/** Prism or Shiki language for a converted query, from its target and output format */
export function queryLanguageFor(target: string, format: string): string | undefined {
  switch (target) {
    case "esql":
      return /siem_rule|ndjson|json/.test(format) ? undefined : "esql";
    case "eql":
      return /siem_rule|ndjson|json/.test(format) ? undefined : "eql";
    case "lucene":
    case "opensearch":
    case "datadog":
      return /siem_rule|ndjson|json|dsl/.test(format) ? undefined : "lucene";
    case "loki":
      return /ruler|grafana|yaml/.test(format) ? undefined : "logql";
    case "log_scale":
      return "logscale";
    case "secops":
      return /yara/.test(format) ? "yaral" : "udm";
    case "sentinel_one":
      return "s1ql";
    case "sentinel_one_pq":
      return "powerquery";
    default:
      return undefined;
  }
}
