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

/** A value as YAML would read it back: numbers stay numbers, the rest strings. */
function typed(value: string): string | number {
  return /^-?\d+$/.test(value.trim()) && value.trim().length < 16 ? Number(value.trim()) : value;
}

function entry(exclusion: Exclusion): Mapping {
  const key = exclusion.modifier === "equals" ? exclusion.field : `${exclusion.field}|${exclusion.modifier}`;
  return { [key]: typed(exclusion.value) };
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

/** Give a rule an id (filters refer to rules by id), right after its title. */
export function withRuleId(ruleContent: string, id = uuid()): string {
  if (/^title:.*$/m.test(ruleContent)) return ruleContent.replace(/^(title:.*)$/m, `$1\nid: ${id}`);
  return `id: ${id}\n${ruleContent}`;
}

/**
 * A Sigma filter excluding events where `field` matches `value` from the
 * rule. With `existing` (a filter made here earlier), the exclusion is added
 * to it: any one matching exclusion drops the event.
 */
export function exclusionFilter(
  rule: { id: string; title?: string; logsource: Mapping },
  exclusion: Exclusion,
  existing?: string,
): string {
  const doc = existing ? firstDocument(existing) : null;
  const filter = doc && isMapping(doc.filter) ? doc.filter : null;
  if (doc && filter && filter.condition === "not selection") {
    const selection = filter.selection;
    const items = Array.isArray(selection) ? selection : isMapping(selection) ? [selection] : [];
    const next = entry(exclusion);
    if (!items.some((i) => JSON.stringify(i) === JSON.stringify(next))) items.push(next);
    filter.selection = items;
    const rules = Array.isArray(filter.rules) ? filter.rules : [];
    if (!rules.includes(rule.id)) filter.rules = [...rules, rule.id];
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
    if (value === undefined || value === null || typeof value === "object") continue;
    const text = String(value);
    counts.set(text, (counts.get(text) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit).map(([v]) => v);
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
export function dropFieldPipeline(
  rule: { id: string; title?: string },
  fields: string[],
  existing?: string,
): string {
  const doc = existing ? firstDocument(existing) : null;
  const steps = doc && Array.isArray(doc.transformations) ? doc.transformations : null;
  const step = steps?.find((s): s is Mapping => isMapping(s) && s.id === DROP_STEP_ID);
  const conditions = step && Array.isArray(step.field_name_conditions) ? step.field_name_conditions : null;
  const include = conditions?.find((c): c is Mapping => isMapping(c) && c.type === "include_fields");
  if (doc && include) {
    const current = Array.isArray(include.fields) ? include.fields.map(String) : [];
    include.fields = [...new Set([...current, ...fields])];
    return yaml.dump(doc, { lineWidth: -1, noRefs: true });
  }
  return yaml.dump(
    {
      name: rule.title ? `Fields removed from ${rule.title}` : "Fields removed from the query",
      // Early, before backend pipelines; both field names are listed anyway
      priority: 1,
      transformations: [
        {
          id: DROP_STEP_ID,
          type: "drop_detection_item",
          rule_conditions: [{ type: "rule_attribute", attribute: "id", value: rule.id }],
          field_name_conditions: [{ type: "include_fields", fields: [...new Set(fields)] }],
        },
      ],
    },
    { lineWidth: -1, noRefs: true },
  );
}
