import * as yaml from "js-yaml";
import { didYouMean } from "@/lib/sigma/validatePipeline";

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

export interface RuleIssue {
  /** error: pySigma rejects the file. warning: it converts, and is probably not what was meant. */
  severity: "error" | "warning";
  /** Stable name of the check, for exports */
  code: string;
  message: string;
  /** Which YAML document of the file, from 0, empty ones left out */
  document: number;
  /** Keys that lead to the problem */
  path: (string | number)[];
  /** Known already for YAML errors, 1-based */
  line?: number;
}

/** What other files need to know about a rule */
export interface RuleFacts {
  document: number;
  kind: "rule" | "correlation" | "filter";
  title?: string;
  id?: string;
  name?: string;
  logsource?: Record<string, unknown>;
  /** Rules a correlation counts or a filter names */
  refs: { ref: string; path: (string | number)[] }[];
}

type Report = (code: string, message: string, path?: (string | number)[], severity?: RuleIssue["severity"]) => void;

const CONDITION_KEYWORDS = new Set(["and", "or", "not", "all", "of", "them"]);

/**
 * Extract the search identifiers a Sigma condition references.
 *
 * Parentheses may be glued to identifiers (`(sel1 or sel2)`), keywords are
 * case-insensitive, quantifiers may be any number (`2 of sel*`), and wildcard
 * patterns (`sel*`) are not plain identifiers. Anything after a legacy `|`
 * aggregation is ignored.
 */
export function conditionIdentifiers(condition: string): string[] {
  const expression = condition.split("|")[0];
  return expression
    .split(/[\s()]+/)
    .filter((token) => token !== "" && !CONDITION_KEYWORDS.has(token.toLowerCase()) && !/^\d+$/.test(token) && !token.includes("*"));
}

/**
 * Check a Sigma rule condition the way pySigma parses it: lower-case `and`,
 * `or`, `not`; selectors `1 of`, `any of`, `all of` followed by an identifier
 * pattern (`sel*`) or `them`; identifiers of letters, digits, `_` and `-`.
 * Returns one message per problem found. The identifiers it uses go into `used`.
 */
export function checkCondition(condition: string, identifiers: string[], used = new Set<string>()): string[] {
  if (condition.includes("|")) {
    return ["The pipe (aggregation) syntax in conditions is not supported; use a correlation rule instead"];
  }
  const bad = condition.match(/[^\sA-Za-z0-9_\-*()]/);
  if (bad) return [`Invalid character '${bad[0]}' in condition: ${condition}`];

  const tokens = condition.match(/[()]|[A-Za-z0-9_\-*]+/g) ?? [];
  const errors: string[] = [];
  let i = 0;
  const peek = () => tokens[i];
  const fail = (message: string): never => {
    throw new Error(message);
  };
  const unexpected = (token: string): never =>
    ["and", "or", "not"].includes(token.toLowerCase()) && token !== token.toLowerCase()
      ? fail(`Condition operators must be lower case ('${token.toLowerCase()}'): ${condition}`)
      : fail(`Unexpected '${token}' in condition: ${condition}`);

  const parseOr = (): void => {
    parseAnd();
    while (peek() === "or") {
      i++;
      parseAnd();
    }
  };
  const parseAnd = (): void => {
    parseNot();
    while (peek() === "and") {
      i++;
      parseNot();
    }
  };
  const parseNot = (): void => {
    if (peek() === "not") {
      i++;
      parseNot();
    } else parseAtom();
  };
  const parseAtom = (): void => {
    const token = peek();
    if (token === undefined) fail(`Condition ends unexpectedly: ${condition}`);
    if (token === "(") {
      i++;
      parseOr();
      if (peek() !== ")") fail(`Missing ')' in condition: ${condition}`);
      i++;
      return;
    }
    if (tokens[i + 1] === "of") {
      if (!["1", "any", "all"].includes(token)) {
        fail(`Invalid quantifier '${token}' in condition (use 1, any or all): ${condition}`);
      }
      const pattern = tokens[i + 2];
      if (pattern === undefined || ["(", ")", "and", "or", "not", "of"].includes(pattern)) {
        fail(`'${token} of' needs a search identifier pattern or 'them': ${condition}`);
      }
      i += 3;
      // `_`-prefixed identifiers only match patterns that start with `_` too
      const re = pattern === "them" ? /^/ : new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\-]/g, "\\$&").replace(/\*/g, ".*")}$`);
      const matches = identifiers.filter((id) => re.test(id) && (pattern.startsWith("_") || !id.startsWith("_")));
      matches.forEach((id) => used.add(id));
      if (!matches.length) errors.push(`Selector '${token} of ${pattern}' doesn't match any search identifier`);
      return;
    }
    if (token === ")" || ["and", "or", "of"].includes(token.toLowerCase())) unexpected(token);
    if (token.toLowerCase() === "not") unexpected(token);
    if (token.includes("*")) fail(`Wildcard '${token}' needs '1 of' or 'all of' in front: ${condition}`);
    i++;
    used.add(token);
    if (!identifiers.includes(token)) errors.push(`Condition references undefined search identifier: ${token}`);
  };

  try {
    parseOr();
    if (i < tokens.length) unexpected(tokens[i]);
  } catch (e) {
    return [...errors, (e as Error).message];
  }
  return errors;
}

type Doc = Record<string, any>;
const isMapping = (v: unknown): v is Doc => typeof v === "object" && v !== null && !Array.isArray(v);

function mergeDeep(base: Doc, over: Doc): Doc {
  const out: Doc = { ...base };
  for (const [k, v] of Object.entries(over)) out[k] = isMapping(v) && isMapping(out[k]) ? mergeDeep(out[k], v) : v;
  return out;
}

const CORRELATION_TYPES = ["event_count", "value_count", "temporal", "temporal_ordered", "value_sum", "value_avg", "value_percentile", "value_median"];
const TEMPORAL_TYPES = ["temporal", "temporal_ordered"];
const CORRELATION_OPERATORS = ["lt", "lte", "gt", "gte", "eq", "neq"];

/** pySigma's modifiers (`modifier_mapping` in sigma/modifiers.py, 2.5.0) */
const MODIFIERS =
  "all neq base64 base64offset cased cidr contains day dotall endswith exists expand fieldref gt gte hour i ignorecase lt lte m minute month multiline re utf16 utf16be utf16le s startswith week wide windash year".split(
    " ",
  );

/** Anything Python's UUID() takes, which is what pySigma reads an id with */
const isUuid = (v: unknown) =>
  typeof v === "string" &&
  /^[0-9a-f]{32}$/i.test(
    v
      .replace("urn:", "")
      .replace("uuid:", "")
      .replace(/^[{}]+|[{}]+$/g, "")
      .replace(/-/g, ""),
  );

/** The forms pySigma accepts: 2026-01-31, 2026/1/31, and a YAML timestamp */
function isDate(v: unknown): boolean {
  const m = /^(\d{4})(?:-(\d\d)-(\d\d)|\/(\d\d?)\/(\d\d?)|-(\d\d?)-(\d\d?)(?:[Tt]|[ \t]+)\d\d?:\d\d:\d\d.*)$/.exec(String(v));
  if (!m) return false;
  const month = Number(m[2] ?? m[4] ?? m[6]);
  const day = Number(m[3] ?? m[5] ?? m[7]);
  return month >= 1 && month <= 12 && day >= 1 && day <= new Date(Date.UTC(Number(m[1]), month, 0)).getUTCDate();
}

function checkMetadata(rule: Doc, report: Report) {
  if (!rule.title) report("missing-field", "Missing required field: title");
  if (rule.id === undefined || rule.id === null) {
    report("missing-id", "The rule has no id. Correlations, filters and rule packs refer to a rule by it", [], "warning");
  } else if (!isUuid(rule.id)) report("invalid-id", `The id must be a UUID: ${rule.id}`, ["id"]);
  if (rule.name !== undefined && rule.name !== null && (typeof rule.name !== "string" || !rule.name)) {
    report("invalid-name", "The name must be text", ["name"]);
  }
  for (const key of ["date", "modified"]) {
    if (rule[key] !== undefined && rule[key] !== null && !isDate(rule[key])) {
      report("invalid-date", `Invalid ${key}: ${rule[key]}. Use yyyy-mm-dd`, [key]);
    }
  }
  // pySigma reads both without regard to case
  const oneOf = (key: string, values: string[]) => {
    if (rule[key] !== undefined && rule[key] !== null && !(typeof rule[key] === "string" && values.includes(rule[key].toLowerCase()))) {
      report(`invalid-${key}`, `Invalid ${key} value: ${rule[key]}. Expected one of: ${values.join(", ")}`, [key]);
    }
  };
  oneOf("level", ["informational", "low", "medium", "high", "critical"]);
  oneOf("status", ["stable", "test", "experimental", "deprecated", "unsupported"]);

  if (rule.tags !== undefined && rule.tags !== null) {
    if (!Array.isArray(rule.tags)) report("invalid-tag", "Tags must be a list", ["tags"]);
    else {
      rule.tags.forEach((tag: unknown, i: number) => {
        if (typeof tag !== "string" || !tag.includes(".")) {
          report("invalid-tag", `The tag '${tag}' needs a namespace, as in attack.t1059`, ["tags", i]);
        } else if (rule.tags.indexOf(tag) < i) report("duplicate-tag", `The tag '${tag}' is listed twice`, ["tags", i], "warning");
      });
    }
  }
}

function checkLogsource(logsource: unknown, report: Report) {
  if (!isMapping(logsource)) {
    report("logsource", "Logsource must be a YAML mapping", ["logsource"]);
  } else if (!logsource.category && !logsource.product && !logsource.service) {
    report("logsource", "Logsource section should specify at least one of: category, product, or service", ["logsource"]);
  }
}

/** Why pySigma refuses a network, or nothing when it takes it */
function cidrProblem(value: string): string | undefined {
  const [ip, prefix] = value.split("/");
  const width = ip.includes(":") ? 128 : 32;
  let bits: string;
  if (width === 32) {
    const parts = ip.split(".");
    if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) < 256)) return "is not a network";
    bits = parts.map((p) => Number(p).toString(2).padStart(8, "0")).join("");
  } else {
    const [head, tail, more] = ip.split("::").map((side) => (side ? side.split(":") : []));
    const groups = tail ? [...head, ...Array(Math.max(1, 8 - head.length - tail.length)).fill("0"), ...tail] : head;
    // An IPv4 address at the end of an IPv6 one is left to pySigma
    if (ip.includes(".")) return;
    if (more || groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return "is not a network";
    bits = groups.map((g) => parseInt(g, 16).toString(2).padStart(16, "0")).join("");
  }
  // No prefix is a single address, and 10.0.0.0/255.0.0.0 is left to pySigma
  if (prefix === undefined || prefix.includes(".")) return;
  if (!/^\d+$/.test(prefix) || Number(prefix) > width) return `has no valid prefix length (0 to ${width})`;
  if (bits.slice(Number(prefix)).includes("1")) return `has bits set after /${prefix}, so it is an address and not a network`;
}

const TEXT_MODIFIERS = [
  "contains",
  "startswith",
  "endswith",
  "re",
  "base64",
  "base64offset",
  "wide",
  "utf16",
  "utf16le",
  "utf16be",
  "windash",
  "cased",
  "cidr",
];
const FLAGS = ["i", "ignorecase", "m", "multiline", "s", "dotall"];

/** A value whose type the modifiers do not take. pySigma reads YAML 1.1, where `yes` is a boolean and 1_000 a number. */
function valueProblem(value: unknown, modifiers: string[]): string | undefined {
  const text = modifiers.find((m) => TEXT_MODIFIERS.includes(m));
  if (text && value === null) return `'${text}' needs text, and the value is empty`;
  if (text && (typeof value === "number" || typeof value === "boolean")) return `'${text}' needs text. Put ${value} in quotes`;
  const order = modifiers.find((m) => ["gt", "gte", "lt", "lte"].includes(m));
  if (order && typeof value === "string" && !modifiers.includes("expand") && !/^[\d_:.+-]*[_:][\d_:.+-]*$/.test(value)) {
    return Number.isFinite(Number(value)) && value.trim()
      ? `'${order}' needs a number. Remove the quotes around ${value}`
      : `'${order}' needs a number, not '${value}'`;
  }
  if (modifiers.includes("exists") && typeof value !== "boolean" && !/^(yes|no|on|off)$/i.test(String(value))) return "'exists' is true or false";
  if (modifiers.includes("cidr") && typeof value === "string" && !modifiers.includes("expand")) {
    const problem = cidrProblem(value);
    if (problem) return `${value} ${problem}`;
  }
}

/** The modifiers of `Field|contains|all`, in a selection or a list of them */
function checkItems(value: unknown, path: (string | number)[], report: Report) {
  if (Array.isArray(value)) {
    value.forEach((v, i) => typeof v === "object" && checkItems(v, [...path, i], report));
    return;
  }
  if (!isMapping(value)) return;
  for (const key of Object.keys(value)) {
    const [field, ...modifiers] = key.split("|");
    const at = [...path, key];
    const unknown = modifiers.filter((m) => !MODIFIERS.includes(m));
    for (const m of unknown) {
      // Anything is close to a word of two or three letters
      const hint = m.length > 3 ? didYouMean(m, MODIFIERS) : "";
      report("unknown-modifier", m ? `Unknown modifier '${m}' on ${field || "keywords"}.${hint}` : `${key} has a | with no modifier after it`, at);
    }
    if (unknown.length) continue;
    const has = (m: string) => modifiers.includes(m);
    const values = Array.isArray(value[key]) ? value[key].length : 1;
    [value[key]].flat().forEach((v, i) => {
      const where = Array.isArray(value[key]) ? [...at, i] : at;
      const problem = v !== null && typeof v === "object" ? `A value of ${field || "keywords"} is a mapping or a list` : valueProblem(v, modifiers);
      if (problem) report("value", problem, where);
    });
    const re = modifiers.indexOf("re");
    const flag = modifiers.findIndex((m) => FLAGS.includes(m));
    if (flag >= 0 && re < 0) report("modifiers", `'${modifiers[flag]}' is a setting of 're', and ${field || "the item"} has no 're'`, at);
    if (re > 0) report("modifiers", `'re' goes first, before '${modifiers[0]}'`, at);
    if (re === 0 && has("cased")) report("modifiers", "'re' is case-sensitive already, and does not take 'cased'", at);
    // A regular expression can match several times in one value, so `re|all` is fine
    if (field && has("all") && values > 1 && !has("contains") && !has("re")) {
      report("modifiers", `'all' without 'contains' needs ${field} to equal ${values} values at once`, at, "warning");
    }
    if (has("base64offset") && !has("contains")) {
      report("modifiers", "'base64offset' needs 'contains' after it, because the encoded text starts and ends inside other text", at, "warning");
    }
    if (has("windash") && has("all")) {
      report("modifiers", "'windash' with 'all' needs every dash variant at once. Split the values into one selection each", at, "warning");
    }
    const twice = modifiers.find((m, i) => m !== "base64" && modifiers.indexOf(m) < i);
    if (twice) report("modifiers", `The modifier '${twice}' is on ${field || "keywords"} twice`, at, "warning");
  }
}

/** Conditions and the search identifiers beside them, in a rule's detection or a filter */
function checkSearches(section: Doc, key: "detection" | "filter", conditions: unknown[], identifiers: string[], report: Report) {
  const used = new Set<string>();
  const list = Array.isArray(section.condition);
  let parsed = true;
  conditions.forEach((condition, i) => {
    if (typeof condition !== "string") return;
    for (const message of checkCondition(condition, identifiers, used)) {
      parsed = false;
      report("condition", message, list ? [key, "condition", i] : [key, "condition"]);
    }
  });
  for (const id of identifiers) {
    const value = section[id];
    if (value === null || (typeof value === "object" && !Object.keys(value).length)) report("empty-selection", `'${id}' is empty`, [key, id]);
    else checkItems(value, [key, id], report);
    // A condition with a problem says too little about what it meant to use
    if (parsed && !used.has(id)) report("unused-selection", `The condition does not use '${id}'`, [key, id], "warning");
  }
}

function checkRule(rule: Doc, report: Report) {
  for (const field of ["logsource", "detection"]) {
    if (!rule[field]) report("missing-field", `Missing required field: ${field}`);
  }

  if (isMapping(rule.detection)) {
    const detection = rule.detection;
    if (!detection.condition) report("missing-field", "Missing required field: detection.condition", ["detection"]);
    // `timeframe` is a (deprecated) detection setting, not a search identifier
    const identifiers = Object.keys(detection).filter((key) => key !== "condition" && key !== "timeframe");
    if (!identifiers.length) {
      report("missing-field", "At least one search identifier is required in the detection section", ["detection"]);
    }
    // Sigma allows a list of conditions as well as a single string.
    const conditions = Array.isArray(detection.condition) ? detection.condition : [detection.condition];
    if (conditions.some((c) => typeof c === "string")) checkSearches(detection, "detection", conditions, identifiers, report);
  } else if (rule.detection) {
    report("detection", "Detection must be a YAML mapping", ["detection"]);
  }

  if (rule.logsource) checkLogsource(rule.logsource, report);
}

function checkCorrelation(rule: Doc, reportAt: Report) {
  const c = rule.correlation;
  const report = (message: string, key?: string | number) => reportAt("correlation", message, key === undefined ? ["correlation"] : ["correlation", key]);
  if (!isMapping(c)) {
    report("Correlation must be a YAML mapping");
    return;
  }
  const type = c.type;
  if (type === undefined) report("Missing required field: correlation.type");
  else if (!CORRELATION_TYPES.includes(type)) {
    report(`Invalid correlation type: ${type}. Expected one of: ${CORRELATION_TYPES.join(", ")}`, "type");
  }
  const temporal = TEMPORAL_TYPES.includes(type);

  if (c.rules === undefined || c.rules === null) {
    if (!temporal) report("Missing required field: correlation.rules");
  } else if (Array.isArray(c.rules)) {
    c.rules.forEach((ref, i) => {
      if (typeof ref !== "string") reportAt("correlation", `Rule reference '${ref}' must be a rule id or name`, ["correlation", "rules", i]);
    });
  } else if (typeof c.rules !== "string") {
    report("correlation.rules must be a rule id or name, or a list of them", "rules");
  }

  if (c.timespan === undefined || c.timespan === null) report("Missing required field: correlation.timespan");
  else {
    const m = typeof c.timespan === "string" ? c.timespan.match(/^([0-9]+)[smhdwMy]$/) : null;
    if (!m || Number(m[1]) <= 0) {
      report(`Invalid timespan: ${c.timespan}. Use a positive number followed by s, m, h, d, w, M or y`, "timespan");
    }
  }

  if (c["group-by"] !== undefined && typeof c["group-by"] !== "string" && !Array.isArray(c["group-by"])) {
    report("correlation.group-by must be a field name or a list of them", "group-by");
  }
  if (c.generate !== undefined && typeof c.generate !== "boolean") {
    report("correlation.generate must be true or false", "generate");
  }

  const condition = c.condition;
  if (condition === undefined || condition === null) {
    if (!temporal) report("Missing required field: correlation.condition");
  } else if (typeof condition === "string") {
    if (!temporal) report("A condition expression (string) only works with temporal and temporal_ordered correlations", "condition");
  } else if (isMapping(condition)) {
    const keys = Object.keys(condition);
    const ops = keys.filter((k) => CORRELATION_OPERATORS.includes(k));
    if (ops.length !== 1) {
      report(`correlation.condition needs exactly one of: ${CORRELATION_OPERATORS.join(", ")}`, "condition");
    }
    const unknown = keys.filter((k) => !CORRELATION_OPERATORS.includes(k) && k !== "field" && k !== "percentile");
    if (unknown.length) report(`Unknown correlation condition keys: ${unknown.join(", ")}`, "condition");
    for (const op of ops) {
      if (typeof condition[op] !== "number" && !(typeof condition[op] === "string" && /^-?\d+(\.\d+)?$/.test(condition[op]))) {
        report(`correlation.condition.${op} must be a number`, "condition");
      }
    }
    if (typeof type === "string" && type.startsWith("value_") && condition.field === undefined) {
      report(`A ${type} correlation needs correlation.condition.field`, "condition");
    }
  } else {
    report("correlation.condition must be a mapping or a string", "condition");
  }
}

function checkFilter(rule: Doc, report: Report) {
  if (!rule.logsource) report("missing-field", "Missing required field: logsource");
  else checkLogsource(rule.logsource, report);
  const f = rule.filter;
  if (!isMapping(f)) {
    report("filter", "Filter must be a YAML mapping", ["filter"]);
    return;
  }
  if (f.rules === undefined) report("filter", "Missing required field: filter.rules (use 'any' for every rule)", ["filter"]);
  const identifiers = Object.keys(f).filter((k) => k !== "rules" && k !== "condition");
  if (typeof f.condition !== "string") report("filter", "filter.condition must be a single string", ["filter"]);
  else checkSearches(f, "filter", [f.condition], identifiers, report);
}

function factsOf(rule: Doc, document: number): RuleFacts {
  const kind = "correlation" in rule ? "correlation" : "filter" in rule && !("detection" in rule) ? "filter" : "rule";
  const text = (v: unknown) => (typeof v === "string" && v ? v : undefined);
  const section = kind === "rule" ? undefined : rule[kind];
  const rules = isMapping(section) ? section.rules : undefined;
  const refs = Array.isArray(rules)
    ? rules.flatMap((ref, i) => (typeof ref === "string" ? [{ ref, path: [kind, "rules", i] }] : []))
    : typeof rules === "string" && !(kind === "filter" && rules.toLowerCase() === "any")
      ? [{ ref: rules, path: [kind, "rules"] }]
      : [];
  return {
    document,
    kind,
    title: text(rule.title),
    id: text(rule.id),
    name: text(rule.name),
    logsource: isMapping(rule.logsource) ? rule.logsource : undefined,
    refs,
  };
}

/**
 * Everything wrong with a Sigma file (rules, correlation rules and filters, in
 * one or more YAML documents), and what other files need to know about it.
 */
export function inspectRules(ruleContent: string): { issues: RuleIssue[]; rules: RuleFacts[]; documents: number } {
  const whole = (message: string, code: string, line = 1) => ({
    issues: [{ severity: "error" as const, code, message, document: 0, path: [], line }],
    rules: [],
    documents: 1,
  });
  let docs: unknown[];
  try {
    // Merge keys (`<<: *anchor`) work in pySigma, which reads YAML with PyYAML
    docs = yaml.loadAll(ruleContent, { schema: yaml.CORE_SCHEMA.withTags(yaml.mergeTag) }).filter((d) => d !== null && d !== undefined);
  } catch (e) {
    const error = e as yaml.YAMLException;
    return whole(`YAML parsing error: ${error.reason ?? error.message}`, "yaml", (error.mark?.line ?? 0) + 1);
  }
  if (!docs.length || !docs.every(isMapping)) return whole("Rule must be a YAML mapping", "yaml");

  const issues: RuleIssue[] = [];
  const rules: RuleFacts[] = [];
  let global: Doc = {};
  (docs as Doc[]).forEach((raw, document) => {
    const report: Report = (code, message, path = [], severity = "error") => issues.push({ severity, code, message, document, path });
    // Collection actions (legacy multi-document rules)
    if (raw.action === "global") {
      const { action: _, ...rest } = raw;
      global = rest;
      return;
    }
    if (raw.action === "reset") {
      global = {};
      return;
    }
    if (raw.action !== undefined && raw.action !== "repeat") {
      report("action", `Unknown collection action: ${raw.action}`, ["action"]);
      return;
    }
    const { action: _, ...plain } = raw;
    const rule = "correlation" in plain || "filter" in plain ? plain : mergeDeep(global, plain);

    checkMetadata(rule, report);
    const facts = factsOf(rule, document);
    if (facts.kind === "correlation") checkCorrelation(rule, report);
    else if (facts.kind === "filter") checkFilter(rule, report);
    else checkRule(rule, report);
    rules.push(facts);
  });
  return { issues, rules, documents: docs.length };
}

/**
 * The errors of a Sigma file as messages.
 * @param ruleContent - The YAML content to validate
 * @returns A validation result object with valid status and any error messages
 */
export function validateSigmaRule(ruleContent: string): ValidationResult {
  const { issues, documents } = inspectRules(ruleContent);
  const errors = issues.filter((i) => i.severity === "error").map((i) => (documents > 1 ? `Document ${i.document + 1}: ${i.message}` : i.message));
  return { valid: errors.length === 0, errors };
}
