/**
 * Evaluating a set of Sigma rules (one YAML document each) against lab events.
 * Rules are grouped by the events their logsource reads, so each group is one
 * evaluator call however many rules it holds.
 */
import * as yaml from "js-yaml";
import { eventsFor, type LabEvent } from "./ingest";

export interface LabRule {
  title: string;
  id?: string;
  level?: string;
  tags: string[];
  logsource: { product?: string; category?: string; service?: string };
  /** The rule as YAML. */
  yaml: string;
  /** Where it came from: the test itself, or a rule pack's file path. */
  origin: string;
  /** The `name` correlation rules can refer to it by. */
  name?: string;
  /** Set on a correlation rule: the ids or names of the rules it counts, and whether those rules also alert alone. */
  correlation?: { rules: string[]; generate: boolean };
}

/** One evaluator call: every rule in `rules` (multi-document YAML) against `events`. */
export type EvaluateRules = (rules: string, events: Record<string, unknown>[]) => Promise<{ matches: { index: number; titles: string[] }[]; error?: string }>;

/** Replays `events` in order through the correlation engine: `rules` holds the correlation and the rules it refers to. */
export type CorrelateRules = (rules: string, events: Record<string, unknown>[]) => Promise<{ fired: { index: number; title: string }[]; error?: string }>;

export interface Detection {
  rule: LabRule;
  events: LabEvent[];
}

/** Split multi-document YAML into rules. Documents without a detection (comments, an empty tail) are skipped. */
export function parseRules(text: string, origin = "test"): LabRule[] {
  const out: LabRule[] = [];
  for (const chunk of text.split(/^---\s*$/m)) {
    if (!chunk.trim()) continue;
    const doc = yaml.loadAll(chunk)[0] as Record<string, unknown> | undefined;
    if (!doc || typeof doc !== "object" || (!doc.detection && !doc.correlation)) continue;
    const correlation = doc.correlation as { rules?: unknown; generate?: unknown } | undefined;
    out.push({
      title: String(doc.title ?? "Untitled rule"),
      id: typeof doc.id === "string" ? doc.id : undefined,
      level: typeof doc.level === "string" ? doc.level : undefined,
      tags: Array.isArray(doc.tags) ? doc.tags.map(String) : [],
      logsource: (doc.logsource ?? {}) as LabRule["logsource"],
      yaml: chunk.trim(),
      origin,
      ...(typeof doc.name === "string" ? { name: doc.name } : {}),
      ...(correlation && typeof correlation === "object"
        ? { correlation: { rules: [correlation.rules].flat().filter((r) => typeof r === "string"), generate: correlation.generate === true } }
        : {}),
    });
  }
  return out;
}

const MODIFIERS = new Set(
  "contains startswith endswith all re i m s cidr base64 base64offset wide utf16 utf16le utf16be windash exists fieldref expand gt gte lt lte cased neq".split(
    " ",
  ),
);
const CONDITION_WORDS = new Set(["and", "or", "not", "of", "them", "all"]);

/**
 * The evaluator skips a rule it cannot compile and reports nothing, so a typo
 * would read as "the rule stayed silent". This catches the common ones: a
 * condition naming a selection that does not exist, and an unknown modifier.
 */
export function lintRule(rule: LabRule): string | null {
  if (rule.correlation) return rule.correlation.rules.length ? null : "the correlation lists no rules";
  const doc = yaml.loadAll(rule.yaml)[0] as { detection?: Record<string, unknown> };
  const detection = doc.detection ?? {};
  const names = Object.keys(detection).filter((k) => k !== "condition" && k !== "timeframe");
  const conditions = [detection.condition].flat().filter((c): c is string => typeof c === "string");
  if (!conditions.length) return "the detection has no condition";
  for (const word of conditions.join(" ").match(/[A-Za-z_][\w*]*/g) ?? []) {
    if (CONDITION_WORDS.has(word.toLowerCase())) continue;
    const known = word.includes("*") ? names.some((n) => new RegExp(`^${word.replaceAll("*", ".*")}$`).test(n)) : names.includes(word);
    if (!known) return `the condition names "${word}", which the detection does not define`;
  }
  const bad = (value: unknown): string | null => {
    if (Array.isArray(value)) return value.map(bad).find((b) => b) ?? null;
    if (!value || typeof value !== "object") return null;
    for (const key of Object.keys(value)) {
      const unknown = key
        .split("|")
        .slice(1)
        .find((m) => !MODIFIERS.has(m));
      if (unknown) return `unknown modifier "${unknown}" on ${key.split("|")[0]}`;
    }
    return null;
  };
  return names.map((n) => bad(detection[n])).find((b) => b) ?? null;
}

const routeKey = (r: LabRule) => `${r.logsource.product ?? ""}|${r.logsource.category ?? ""}|${r.logsource.service ?? ""}`;

/**
 * Evaluate rules against events. Returns one detection per rule that matched,
 * and the errors of rules the evaluator rejected (the other rules still run).
 */
export async function detect(
  rules: LabRule[],
  events: LabEvent[],
  evaluate: EvaluateRules,
  correlate?: CorrelateRules,
): Promise<{ detections: Detection[]; read: LabEvent[]; errors: string[] }> {
  const correlations = rules.filter((r) => r.correlation);
  // As in Sigma, a rule a correlation counts does not alert alone, unless the correlation says `generate: true`
  const counted = new Set(correlations.filter((c) => !c.correlation!.generate).flatMap((c) => c.correlation!.rules));
  const refersTo = (ref: string, r: LabRule) => !r.correlation && (r.id === ref || r.name === ref);
  const alone = rules.filter((r) => !r.correlation && ![...counted].some((ref) => refersTo(ref, r)));

  const groups = new Map<string, LabRule[]>();
  for (const rule of alone) groups.set(routeKey(rule), [...(groups.get(routeKey(rule)) ?? []), rule]);

  const found = new Map<LabRule, LabEvent[]>();
  const read = new Set<LabEvent>();
  const errors: string[] = [];

  const run = async (batch: LabRule[], rows: LabEvent[]): Promise<void> => {
    const result = await evaluate(
      batch.map((r) => r.yaml).join("\n---\n"),
      rows.map((e) => e.data),
    );
    if (result.error) {
      // One rule the evaluator cannot read fails its whole batch: find it by halving
      if (batch.length === 1) return void errors.push(`${batch[0].title}: ${result.error}`);
      const half = Math.ceil(batch.length / 2);
      await run(batch.slice(0, half), rows);
      return run(batch.slice(half), rows);
    }
    for (const match of result.matches)
      for (const title of match.titles) {
        const rule = batch.find((r) => r.title === title);
        if (rule) found.set(rule, [...(found.get(rule) ?? []), rows[match.index]]);
      }
  };

  for (const batch of groups.values()) {
    const rows = eventsFor(batch[0].logsource, events);
    for (const e of rows) read.add(e);
    if (rows.length) await run(batch, rows);
  }

  for (const rule of correlations) {
    const members: LabRule[] = [];
    const unknown = rule.correlation!.rules.filter((ref) => {
      const hits = rules.filter((r) => refersTo(ref, r));
      members.push(...hits);
      return !hits.length;
    });
    if (unknown.length) {
      errors.push(`${rule.title}: no rule has the id or name "${unknown[0]}"`);
      continue;
    }
    if (!correlate) {
      errors.push(`${rule.title}: this runner has no correlation engine`);
      continue;
    }
    // The events of every log source the counted rules read, in the order they arrived
    const rows = [...new Set(members.flatMap((m) => eventsFor(m.logsource, events)))].sort((a, b) => a.id - b.id);
    for (const e of rows) read.add(e);
    if (!rows.length) continue;
    const result = await correlate(
      [...new Set(members), rule].map((r) => r.yaml).join("\n---\n"),
      rows.map((e) => ({ "@timestamp": e.time, ...e.data })),
    );
    if (result.error) {
      errors.push(`${rule.title}: ${result.error}`);
      continue;
    }
    const hits = result.fired.filter((f) => f.title === rule.title).map((f) => rows[f.index]);
    if (hits.length) found.set(rule, hits);
  }
  return {
    detections: rules.filter((r) => found.has(r)).map((rule) => ({ rule, events: found.get(rule)! })),
    read: events.filter((e) => read.has(e)),
    errors,
  };
}
