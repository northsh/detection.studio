/**
 * Whether a pySigma processing step applies to a rule (its `rule_conditions`)
 * and to a field (its `field_name_conditions`), as far as can be told without
 * pySigma itself.
 *
 * Answers are three-valued: true, false, or undefined when the step uses a
 * condition we can't evaluate here (e.g. processing state or detection items).
 * Callers that change a pipeline should only rely on a definite answer.
 */

type Mapping = Record<string, unknown>;
export type Maybe = boolean | undefined;

const isMapping = (v: unknown): v is Mapping => !!v && typeof v === "object" && !Array.isArray(v);

/** The logsource fields pySigma's logsource condition compares. */
export const LOGSOURCE_KEYS = ["category", "product", "service"] as const;

/** A rule's logsource as plain strings (missing keys left out). */
export function ruleLogsource(rule: Mapping): Partial<Record<(typeof LOGSOURCE_KEYS)[number], string>> {
  const ls = isMapping(rule.logsource) ? rule.logsource : {};
  const out: Partial<Record<(typeof LOGSOURCE_KEYS)[number], string>> = {};
  for (const key of LOGSOURCE_KEYS) {
    const value = ls[key];
    if (typeof value === "string" && value) out[key] = value;
  }
  return out;
}

const and = (values: Maybe[]): Maybe => (values.includes(false) ? false : values.every((v) => v === true) ? true : undefined);
const or = (values: Maybe[]): Maybe => (values.includes(true) ? true : values.every((v) => v === false) ? false : undefined);
const not = (value: Maybe): Maybe => (value === undefined ? undefined : !value);

/** One rule condition, as pySigma's rule condition classes would decide it. */
function ruleCondition(cond: unknown, rule: Mapping): Maybe {
  if (!isMapping(cond)) return undefined;
  const ls = ruleLogsource(rule);
  switch (cond.type) {
    case "logsource":
      // pySigma: an unset key in the condition matches anything; a set key must be equal
      return LOGSOURCE_KEYS.every((key) => cond[key] == null || cond[key] === ls[key]);
    case "tag": {
      const tags = Array.isArray(rule.tags) ? rule.tags : [];
      return typeof cond.tag === "string" ? tags.includes(cond.tag) : undefined;
    }
    case "rule_attribute": {
      const op = cond.op ?? "eq";
      const actual = rule[String(cond.attribute)];
      if (typeof actual !== "string" || typeof cond.value !== "string") return undefined;
      if (op === "eq") return actual === cond.value;
      if (op === "ne") return actual !== cond.value;
      return undefined;
    }
    case "is_sigma_rule":
      return !("correlation" in rule);
    case "is_sigma_correlation_rule":
      return "correlation" in rule;
    default:
      return undefined;
  }
}

/** One field-name condition for a field. */
function fieldCondition(cond: unknown, field: string): Maybe {
  if (!isMapping(cond)) return undefined;
  const fields = Array.isArray(cond.fields) ? cond.fields.map(String) : typeof cond.fields === "string" ? [cond.fields] : null;
  if (!fields) return undefined;
  let matches: boolean;
  if ((cond.mode ?? "plain") === "plain") {
    matches = fields.includes(field);
  } else {
    try {
      matches = fields.some((pattern) => new RegExp(`^(?:${pattern})$`).test(field));
    } catch {
      return undefined;
    }
  }
  if (cond.type === "include_fields") return matches;
  if (cond.type === "exclude_fields") return !matches;
  return undefined;
}

/**
 * Evaluate a boolean expression over condition ids (`a and not (b or c)`),
 * as pySigma's `*_cond_expr`. Undefined if it doesn't parse.
 */
function expression(text: string, values: Record<string, Maybe>): Maybe {
  const tokens = text.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  let failed = false;
  const primary = (): Maybe => {
    const token = tokens[i++];
    if (token === "not") return not(primary());
    if (token === "(") {
      const value = disjunction();
      if (tokens[i++] !== ")") failed = true;
      return value;
    }
    if (token === undefined || !(token in values)) {
      failed = true;
      return undefined;
    }
    return values[token];
  };
  const conjunction = (): Maybe => {
    const parts = [primary()];
    while (tokens[i] === "and") {
      i++;
      parts.push(primary());
    }
    return and(parts);
  };
  const disjunction = (): Maybe => {
    const parts = [conjunction()];
    while (tokens[i] === "or") {
      i++;
      parts.push(conjunction());
    }
    return or(parts);
  };
  const value = disjunction();
  return failed || i !== tokens.length ? undefined : value;
}

/**
 * Combine a step's conditions of one kind (`rule` or `field_name`), with its
 * `<kind>_cond_op`, `<kind>_cond_expr` and `<kind>_cond_not` keys.
 */
function conditions(step: Mapping, kind: "rule" | "field_name", decide: (cond: unknown) => Maybe): Maybe {
  const list = step[`${kind}_conditions`];
  if (list == null) return true;
  let result: Maybe;
  const expr = step[`${kind}_cond_expr`];
  if (typeof expr === "string" && isMapping(list)) {
    const values = Object.fromEntries(Object.entries(list).map(([id, cond]) => [id, decide(cond)]));
    result = expression(expr, values);
  } else if (Array.isArray(list)) {
    const values = list.map(decide);
    result = step[`${kind}_cond_op`] === "or" ? or(values) : and(values);
  } else {
    return undefined;
  }
  return step[`${kind}_cond_not`] === true ? not(result) : result;
}

/** Whether a processing step applies to the rule (its rule_conditions). */
export function stepAppliesToRule(step: unknown, rule: Mapping): Maybe {
  if (!isMapping(step)) return undefined;
  if (step.detection_item_conditions != null) return undefined;
  return conditions(step, "rule", (cond) => ruleCondition(cond, rule));
}

/** Whether a processing step applies to a field (its field_name_conditions). */
export function stepAppliesToField(step: unknown, field: string): Maybe {
  if (!isMapping(step)) return undefined;
  return conditions(step, "field_name", (cond) => fieldCondition(cond, field));
}
