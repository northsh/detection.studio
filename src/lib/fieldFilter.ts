import * as yaml from "js-yaml";
import { v4 as uuid } from "uuid";

/** Sigma modifiers offered when excluding a value. */
export const EXCLUDE_MODIFIERS = [
  { id: "equals", label: "is" },
  { id: "contains", label: "contains" },
  { id: "startswith", label: "starts with" },
  { id: "endswith", label: "ends with" },
  { id: "re", label: "matches regex" },
] as const;
export type ExcludeModifier = (typeof EXCLUDE_MODIFIERS)[number]["id"];

export interface Exclusion {
  field: string;
  modifier: ExcludeModifier;
  value: string;
}

type Mapping = Record<string, unknown>;
const isMapping = (v: unknown): v is Mapping => typeof v === "object" && v !== null && !Array.isArray(v);

function firstDocument(content: string): Mapping | null {
  try {
    const docs = yaml.loadAll(content);
    return isMapping(docs[0]) ? docs[0] : null;
  } catch {
    return null;
  }
}

/** The first document of a file this module wrote earlier; throws rather than overwrite YAML that doesn't parse. */
function existingDocument(content: string | undefined, what: string): Mapping | null {
  if (!content?.trim()) return null;
  let docs: unknown[];
  try {
    docs = yaml.loadAll(content);
  } catch (e) {
    throw new Error(`The ${what} has a YAML error; fix it first (${(e as Error).message.split("\n")[0]})`, { cause: e });
  }
  return isMapping(docs[0]) ? docs[0] : null;
}

/** Whether a filter's logsource covers the rule's, as pySigma checks before applying a filter. */
function coversLogsource(filter: unknown, rule: Mapping): boolean {
  if (!isMapping(filter)) return false;
  return ["category", "product", "service"].every((k) => filter[k] === undefined || filter[k] === null || filter[k] === rule[k]);
}

/**
 * A value as YAML would read it back: integers stay numbers, the rest
 * strings. Only canonical integers: "007" or "-0" would not read back as
 * written, so they stay strings.
 */
function typed(value: string): string | number {
  const text = value.trim();
  return /^(0|-?[1-9]\d*)$/.test(text) && text.length < 16 ? Number(text) : value;
}

/**
 * A literal value as a Sigma string: `*` and `?` are wildcards and `\`
 * escapes them (and itself), so they are escaped to match as written.
 * A backslash before any other character is literal and stays as it is.
 */
export function sigmaLiteral(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === "*" || c === "?") out += `\\${c}`;
    else if (c === "\\" && /[*?\\]/.test(value[i + 1] ?? "")) out += "\\\\";
    else out += c;
  }
  return out;
}

/** One entry of the exclusions list. Several exclusions make one entry: an event is dropped when it meets them all. */
function entry(exclusion: Exclusion | Exclusion[]): Mapping {
  const map: Mapping = {};
  for (const one of [exclusion].flat()) {
    const key = one.modifier === "equals" ? one.field : `${one.field}|${one.modifier}`;
    const value = typed(one.value);
    map[key] = typeof value === "string" && one.modifier !== "re" ? sigmaLiteral(value) : value;
  }
  return map;
}

/** The rule's id, title and logsource, or null if it doesn't parse. */
export function ruleInfo(ruleContent: string): { id?: string; title?: string; logsource: Mapping } | null {
  const rule = firstDocument(ruleContent);
  if (!rule) return null;
  return {
    id: typeof rule.id === "string" ? rule.id : undefined,
    title: typeof rule.title === "string" ? rule.title : undefined,
    logsource: isMapping(rule.logsource) ? rule.logsource : {},
  };
}

/** Lines after `start` that continue its value: indented (a block scalar, a multi-line string). */
function valueEnd(lines: string[], start: number, end: number): number {
  let last = start;
  for (let i = start + 1; i < end; i++) {
    if (/^[ \t]+\S/.test(lines[i])) last = i;
    else if (lines[i].trim() !== "") break;
  }
  return last + 1;
}

/**
 * Give a rule an id (filters refer to rules by id), right after its title.
 * An `id:` that is there but empty (or not a string) gets the id as its value
 * rather than a second `id:` key. Only the first YAML document is changed.
 */
export function withRuleId(ruleContent: string, id = uuid()): string {
  const lines = ruleContent.split("\n");
  const cr = lines[0]?.endsWith("\r") ? "\r" : "";
  // The first document's body: after directives, comments and a `---`
  let start = 0;
  while (start < lines.length && /^(\s*(#.*)?|%.*|---\s*)\r?$/.test(lines[start])) {
    const marker = lines[start].startsWith("---");
    start++;
    if (marker) break;
  }
  let end = lines.findIndex((l, i) => i >= start && /^(---|\.\.\.)(\s|$)/.test(l));
  if (end < 0) end = lines.length;
  const find = (key: string) => lines.findIndex((l, i) => i >= start && i < end && new RegExp(`^${key}:(\\s|$)`).test(l));
  const line = `id: ${id}${cr}`;
  const existing = find("id");
  if (existing >= 0) {
    lines.splice(existing, valueEnd(lines, existing, end) - existing, line);
  } else {
    const title = find("title");
    lines.splice(title >= 0 ? valueEnd(lines, title, end) : start, 0, line);
  }
  return lines.join("\n");
}

/**
 * The selection exclusions are added to: `x` in a condition `not x` or
 * `(...) and not x` (the parenthesis closing at the end), so that adding to
 * it excludes more events whatever the rest says.
 */
function exclusionKey(condition: string): string | null {
  const alone = condition.match(/^not\s+([\w-]+)$/);
  if (alone) return alone[1];
  const anded = condition.match(/^(\(.*\))\s+and\s+not\s+([\w-]+)$/s);
  if (!anded) return null;
  let depth = 0;
  const group = anded[1];
  for (let i = 0; i < group.length; i++) {
    depth += group[i] === "(" ? 1 : group[i] === ")" ? -1 : 0;
    if (depth === 0 && i < group.length - 1) return null;
  }
  return anded[2];
}

/**
 * A Sigma filter excluding events where `field` matches `value` from the
 * rule. With `existing` (a filter made here earlier), the exclusion is added
 * to it: any one matching exclusion drops the event. The existing filter is
 * kept applying to the rule: its id is referenced and its logsource covers
 * the rule's. A condition edited by hand is kept and the exclusions are
 * and-ed to it.
 */
export function exclusionFilter(rule: { id: string; title?: string; logsource: Mapping }, exclusion: Exclusion | Exclusion[], existing?: string): string {
  const doc = existingDocument(existing, "filter");
  const filter = doc && isMapping(doc.filter) ? doc.filter : null;
  if (doc && filter && typeof filter.condition === "string" && filter.condition.trim()) {
    const condition = filter.condition.trim();
    let key = exclusionKey(condition);
    if (!key || key === "rules" || key === "condition" || (condition !== `not ${key}` && !(key in filter))) {
      key = "exclusions";
      for (let n = 2; key in filter; n++) key = `exclusions_${n}`;
      filter.condition = `(${condition}) and not ${key}`;
    }
    const selection = filter[key];
    const items = Array.isArray(selection) ? selection : isMapping(selection) ? [selection] : [];
    const next = entry(exclusion);
    const same = items.findIndex((i) => JSON.stringify(i) === JSON.stringify(next));
    // A repeated exclusion moves to the end, where the editor looks for the key's last value
    if (same >= 0) items.splice(same, 1);
    items.push(next);
    filter[key] = items;
    const rules = filter.rules;
    if (typeof rules === "string") {
      // A single reference, or "any" (every rule of the logsource)
      if (rules.toLowerCase() !== "any" && rules !== rule.id) filter.rules = [rules, rule.id];
    } else if (Array.isArray(rules)) {
      // An empty list means "any" to pySigma
      if (rules.length && !rules.includes(rule.id)) filter.rules = [...rules, rule.id];
    } else {
      filter.rules = [rule.id];
    }
    // pySigma applies a filter only to rules whose logsource it covers
    if (Object.keys(rule.logsource).length && !coversLogsource(doc.logsource, rule.logsource)) doc.logsource = rule.logsource;
    return yaml.dump(doc, { lineWidth: -1, noRefs: true });
  }
  const title = rule.title ? `Exclusions for ${rule.title}` : "Exclusions";
  return yaml.dump(
    {
      title,
      id: uuid(),
      description: "Events excluded from the rule. Each entry under selection drops matching events.",
      logsource: rule.logsource,
      filter: {
        rules: [rule.id],
        selection: [entry(exclusion)],
        condition: "not selection",
      },
    },
    { lineWidth: -1, noRefs: true },
  );
}

/** Distinct values of a field in sample events (JSON array or NDJSON), most common first. */
export function sampleValues(eventsJson: string | null | undefined, field: string, limit = 20): string[] {
  if (!eventsJson) return [];
  let events: unknown[] = [];
  try {
    const parsed = JSON.parse(eventsJson);
    events = Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    events = eventsJson
      .split("\n")
      .filter((l) => l.trim())
      .flatMap((l) => {
        try {
          return [JSON.parse(l)];
        } catch {
          return [];
        }
      });
  }
  const counts = new Map<string, number>();
  for (const event of events) {
    if (!isMapping(event)) continue;
    let value: unknown = event[field];
    if (value === undefined && field.includes(".")) {
      value = field.split(".").reduce<unknown>((v, k) => (isMapping(v) ? v[k] : undefined), event);
    }
    // A list matches by any of its values, as Sigma does
    for (const v of Array.isArray(value) ? value : [value]) {
      if (v === undefined || v === null || typeof v === "object") continue;
      const text = String(v);
      counts.set(text, (counts.get(text) ?? 0) + 1);
    }
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([v]) => v);
}

/** The transformation id of the drop step, so later removals join it. */
export const DROP_STEP_ID = "remove_fields_from_query";

/**
 * A processing pipeline removing fields from one rule's query: the
 * detection items on those fields are dropped (a selection left empty drops
 * out of the condition). Scoped to the rule by id, so other rules keep them.
 *
 * `fields` should hold the rule's field name and the names it is mapped to:
 * whichever runs first, this pipeline or a field mapping, the step matches.
 * With `existing` (a pipeline made here earlier), the fields are added to it.
 */
export function dropFieldPipeline(rule: { id: string; title?: string }, fields: string[], existing?: string): string {
  const doc = existingDocument(existing, "pipeline");
  const steps = doc && Array.isArray(doc.transformations) ? doc.transformations : null;
  const includeOf = (s: unknown) =>
    isMapping(s) && Array.isArray(s.field_name_conditions)
      ? s.field_name_conditions.find((c): c is Mapping => isMapping(c) && c.type === "include_fields")
      : undefined;
  const step = steps?.find((s): s is Mapping => isMapping(s) && s.id === DROP_STEP_ID && !!includeOf(s));
  const include = step && includeOf(step);
  const ruleCondition = { type: "rule_attribute", attribute: "id", value: rule.id };
  if (doc && step && include) {
    const current = Array.isArray(include.fields) ? include.fields.map(String) : typeof include.fields === "string" ? [include.fields] : [];
    include.fields = [...new Set([...current, ...fields])];
    // The rule's id may have changed since: keep the step on this rule
    const conditions = Array.isArray(step.rule_conditions) ? step.rule_conditions : null;
    const byId = conditions?.find((c): c is Mapping => isMapping(c) && c.type === "rule_attribute" && c.attribute === "id");
    if (byId) byId.value = rule.id;
    return yaml.dump(doc, { lineWidth: -1, noRefs: true });
  }
  const newStep = {
    id: DROP_STEP_ID,
    type: "drop_detection_item",
    rule_conditions: [ruleCondition],
    field_name_conditions: [{ type: "include_fields", fields: [...new Set(fields)] }],
  };
  // A pipeline edited by hand keeps its other steps
  if (doc && steps) {
    steps.push(newStep);
    return yaml.dump(doc, { lineWidth: -1, noRefs: true });
  }
  return yaml.dump(
    {
      name: rule.title ? `Fields removed from ${rule.title}` : "Fields removed from the query",
      // Early, before backend pipelines; both field names are listed anyway
      priority: 1,
      transformations: [newStep],
    },
    { lineWidth: -1, noRefs: true },
  );
}
