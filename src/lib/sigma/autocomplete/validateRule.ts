import * as yaml from "js-yaml";

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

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
    .filter(
      (token) =>
        token !== "" &&
        !CONDITION_KEYWORDS.has(token.toLowerCase()) &&
        !/^\d+$/.test(token) &&
        !token.includes("*"),
    );
}

/**
 * Check a Sigma rule condition the way pySigma parses it: lower-case `and`,
 * `or`, `not`; selectors `1 of`, `any of`, `all of` followed by an identifier
 * pattern (`sel*`) or `them`; identifiers of letters, digits, `_` and `-`.
 * Returns one message per problem found.
 */
export function checkCondition(condition: string, identifiers: string[]): string[] {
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
      const re =
        pattern === "them"
          ? /^/
          : new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\-]/g, "\\$&").replace(/\*/g, ".*")}$`);
      const matches = identifiers.filter((id) => re.test(id) && (pattern.startsWith("_") || !id.startsWith("_")));
      if (!matches.length) errors.push(`Selector '${token} of ${pattern}' doesn't match any search identifier`);
      return;
    }
    if (token === ")" || ["and", "or", "of"].includes(token.toLowerCase())) unexpected(token);
    if (token.toLowerCase() === "not") unexpected(token);
    if (token.includes("*")) fail(`Wildcard '${token}' needs '1 of' or 'all of' in front: ${condition}`);
    i++;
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

const CORRELATION_TYPES = [
  "event_count",
  "value_count",
  "temporal",
  "temporal_ordered",
  "value_sum",
  "value_avg",
  "value_percentile",
  "value_median",
];
const TEMPORAL_TYPES = ["temporal", "temporal_ordered"];
const CORRELATION_OPERATORS = ["lt", "lte", "gt", "gte", "eq", "neq"];

function checkLogsource(logsource: unknown, errors: string[]) {
  if (!isMapping(logsource)) {
    errors.push("Logsource must be a YAML mapping");
  } else if (!logsource.category && !logsource.product && !logsource.service) {
    errors.push("Logsource section should specify at least one of: category, product, or service");
  }
}

function checkRule(rule: Doc, errors: string[]) {
  for (const field of ["title", "logsource", "detection"]) {
    if (!rule[field]) errors.push(`Missing required field: ${field}`);
  }

  if (isMapping(rule.detection)) {
    const detection = rule.detection;
    if (!detection.condition) errors.push("Missing required field: detection.condition");
    // `timeframe` is a (deprecated) detection setting, not a search identifier
    const searchIdentifiers = Object.keys(detection).filter((key) => key !== "condition" && key !== "timeframe");
    if (!searchIdentifiers.length) {
      errors.push("At least one search identifier is required in the detection section");
    }
    // Sigma allows a list of conditions as well as a single string.
    const conditions = Array.isArray(detection.condition) ? detection.condition : [detection.condition];
    for (const condition of conditions) {
      if (typeof condition === "string") errors.push(...checkCondition(condition, searchIdentifiers));
    }
  } else if (rule.detection) {
    errors.push("Detection must be a YAML mapping");
  }

  if (rule.logsource) checkLogsource(rule.logsource, errors);
}

function checkCorrelation(rule: Doc, errors: string[]) {
  if (!rule.title) errors.push("Missing required field: title");
  const c = rule.correlation;
  if (!isMapping(c)) {
    errors.push("Correlation must be a YAML mapping");
    return;
  }
  const type = c.type;
  if (type === undefined) errors.push("Missing required field: correlation.type");
  else if (!CORRELATION_TYPES.includes(type)) {
    errors.push(`Invalid correlation type: ${type}. Expected one of: ${CORRELATION_TYPES.join(", ")}`);
  }
  const temporal = TEMPORAL_TYPES.includes(type);

  if (c.rules === undefined || c.rules === null) {
    if (!temporal) errors.push("Missing required field: correlation.rules");
  } else if (Array.isArray(c.rules)) {
    for (const ref of c.rules) if (typeof ref !== "string") errors.push(`Rule reference '${ref}' must be a rule id or name`);
  } else if (typeof c.rules !== "string") {
    errors.push("correlation.rules must be a rule id or name, or a list of them");
  }

  if (c.timespan === undefined || c.timespan === null) errors.push("Missing required field: correlation.timespan");
  else {
    const m = typeof c.timespan === "string" ? c.timespan.match(/^([0-9]+)[smhdwMy]$/) : null;
    if (!m || Number(m[1]) <= 0) {
      errors.push(`Invalid timespan: ${c.timespan}. Use a positive number followed by s, m, h, d, w, M or y`);
    }
  }

  if (c["group-by"] !== undefined && typeof c["group-by"] !== "string" && !Array.isArray(c["group-by"])) {
    errors.push("correlation.group-by must be a field name or a list of them");
  }
  if (c.generate !== undefined && typeof c.generate !== "boolean") {
    errors.push("correlation.generate must be true or false");
  }

  const condition = c.condition;
  if (condition === undefined || condition === null) {
    if (!temporal) errors.push("Missing required field: correlation.condition");
  } else if (typeof condition === "string") {
    if (!temporal) errors.push("A condition expression (string) only works with temporal and temporal_ordered correlations");
  } else if (isMapping(condition)) {
    const keys = Object.keys(condition);
    const ops = keys.filter((k) => CORRELATION_OPERATORS.includes(k));
    if (ops.length !== 1) {
      errors.push(`correlation.condition needs exactly one of: ${CORRELATION_OPERATORS.join(", ")}`);
    }
    const unknown = keys.filter((k) => !CORRELATION_OPERATORS.includes(k) && k !== "field" && k !== "percentile");
    if (unknown.length) errors.push(`Unknown correlation condition keys: ${unknown.join(", ")}`);
    for (const op of ops) {
      if (typeof condition[op] !== "number" && !(typeof condition[op] === "string" && /^-?\d+(\.\d+)?$/.test(condition[op]))) {
        errors.push(`correlation.condition.${op} must be a number`);
      }
    }
    if (typeof type === "string" && type.startsWith("value_") && condition.field === undefined) {
      errors.push(`A ${type} correlation needs correlation.condition.field`);
    }
  } else {
    errors.push("correlation.condition must be a mapping or a string");
  }
}

function checkFilter(rule: Doc, errors: string[]) {
  if (!rule.title) errors.push("Missing required field: title");
  if (!rule.logsource) errors.push("Missing required field: logsource");
  else checkLogsource(rule.logsource, errors);
  const f = rule.filter;
  if (!isMapping(f)) {
    errors.push("Filter must be a YAML mapping");
    return;
  }
  if (f.rules === undefined) errors.push("Missing required field: filter.rules (use 'any' for every rule)");
  const identifiers = Object.keys(f).filter((k) => k !== "rules" && k !== "condition");
  if (typeof f.condition !== "string") errors.push("filter.condition must be a single string");
  else errors.push(...checkCondition(f.condition, identifiers));
}

/**
 * Validates a Sigma file for common issues and syntax problems: rules,
 * correlation rules and filters, one or more YAML documents.
 * @param ruleContent - The YAML content to validate
 * @returns A validation result object with valid status and any error messages
 */
export function validateSigmaRule(ruleContent: string): ValidationResult {
  let docs: unknown[];
  try {
    // Merge keys (`<<: *anchor`) work in pySigma, which reads YAML with PyYAML
    docs = yaml.loadAll(ruleContent, { schema: yaml.CORE_SCHEMA.withTags(yaml.mergeTag) }).filter((d) => d !== null && d !== undefined);
  } catch (error) {
    return { valid: false, errors: [`YAML parsing error: ${(error as Error).message}`] };
  }
  if (!docs.length || !docs.every(isMapping)) {
    return { valid: false, errors: ["Rule must be a YAML mapping"] };
  }

  const all: string[] = [];
  let global: Doc = {};
  (docs as Doc[]).forEach((raw, n) => {
    const errors: string[] = [];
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
      all.push(`${docs.length > 1 ? `Document ${n + 1}: ` : ""}Unknown collection action: ${raw.action}`);
      return;
    }
    const { action: _, ...plain } = raw;
    const rule = "correlation" in plain || "filter" in plain ? plain : mergeDeep(global, plain);

    if ("correlation" in rule) checkCorrelation(rule, errors);
    else if ("filter" in rule && !("detection" in rule)) checkFilter(rule, errors);
    else checkRule(rule, errors);

    if (rule.level && !["informational", "low", "medium", "high", "critical"].includes(rule.level)) {
      errors.push(
        `Invalid level value: ${rule.level}. Expected one of: informational, low, medium, high, critical`,
      );
    }
    if (rule.status && !["stable", "test", "experimental", "deprecated", "unsupported"].includes(rule.status)) {
      errors.push(
        `Invalid status value: ${rule.status}. Expected one of: stable, test, experimental, deprecated, unsupported`,
      );
    }
    all.push(...errors.map((e) => (docs.length > 1 ? `Document ${n + 1}: ${e}` : e)));
  });

  return { valid: all.length === 0, errors: all };
}
