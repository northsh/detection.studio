/**
 * Read and change a Sigma rule as a document: add a condition, exclude
 * events, add a value, change a modifier. The rule's comments, key order and
 * indentation stay as written, so an edit made from the interface reads like
 * one made by hand. Only the first YAML document is edited; others are kept.
 */
import { type Document, isMap, isScalar, isSeq, parseAllDocuments, type YAMLMap } from "yaml";
import { v4 as uuid } from "uuid";
import { sigmaLiteral } from "@/lib/fieldFilter";

export const MODIFIERS = [
  { id: "equals", label: "is" },
  { id: "contains", label: "contains" },
  { id: "startswith", label: "starts with" },
  { id: "endswith", label: "ends with" },
  { id: "re", label: "matches regex" },
] as const;
export type Modifier = (typeof MODIFIERS)[number]["id"];
export type Value = string | number | boolean | null;

/** One test of a field: `Image|endswith: /curl`. */
export interface Condition {
  field: string;
  modifier: Modifier;
  value: Value;
}

/** A detection item as written: `CommandLine|contains|all: [a, b]`. */
export interface DetectionItem {
  key: string;
  field: string;
  modifiers: string[];
  values: Value[];
}

export interface Selection {
  name: string;
  /** A map of fields (all must match), a list of maps (any may match) or a list of keywords. */
  kind: "map" | "list" | "keywords";
  /** One group of items per map: a `map` selection has one group. */
  groups: DetectionItem[][];
  keywords: Value[];
}

/** An edit the rule cannot take, in words for the person editing. */
export class SigmaEditError extends Error {}

const WORD = /^[\w-]+$/;

/** The detection key of a condition: the field, with its modifier unless it tests equality. */
export function detectionKey(condition: Pick<Condition, "field" | "modifier">): string {
  return condition.modifier === "equals" ? condition.field : `${condition.field}|${condition.modifier}`;
}

/** The value as Sigma reads it: `*`, `?` and `\` before them escaped, unless it is a regular expression. */
function detectionValue(condition: Condition): Value {
  return typeof condition.value === "string" && condition.modifier !== "re" ? sigmaLiteral(condition.value) : condition.value;
}

/** Conditions as one detection map. Two on the same key become a list under `|all`, since a plain list means any. */
export function detectionMap(conditions: Condition[]): Record<string, Value | Value[]> {
  const byKey = new Map<string, Value[]>();
  for (const condition of conditions) {
    const key = detectionKey(condition);
    byKey.set(key, [...(byKey.get(key) ?? []), detectionValue(condition)]);
  }
  const map: Record<string, Value | Value[]> = {};
  for (const [key, values] of byKey) {
    if (values.length === 1) map[key] = values[0];
    else if (key.includes("|")) map[`${key}|all`] = values;
    // Equality with two different values cannot hold: keep the last
    else map[key] = values[values.length - 1];
  }
  return map;
}

/**
 * The condition for a part of a field's value picked out by hand: the whole
 * value tests equality, a part from the start `startswith`, a part up to the
 * end `endswith`, anything else `contains`.
 */
export function conditionFromRange(field: string, text: string, start: number, end: number): Condition {
  const from = Math.max(0, Math.min(start, end));
  const to = Math.min(text.length, Math.max(start, end));
  const value = text.slice(from, to);
  const modifier: Modifier = from === 0 && to === text.length ? "equals" : from === 0 ? "startswith" : to === text.length ? "endswith" : "contains";
  return { field, modifier, value };
}

function itemOf(key: string, value: unknown): DetectionItem {
  const [field, ...modifiers] = key.split("|");
  const values = (Array.isArray(value) ? value : [value]).filter((v): v is Value => v === null || typeof v !== "object");
  return { key, field, modifiers, values };
}

/** The indentation the rule is written with, so an edit keeps it. */
function indentOf(content: string): { indent: number; indentSeq: boolean } {
  const first = content.match(/^( +)\S/m);
  const indent = Math.min(8, Math.max(2, first ? first[1].length : 2));
  // A list under a key: at the key's own column, or one step in
  const flush = /^( *)[^\s#-][^\n]*:[ \t]*(#.*)?\r?\n\1- /m.test(content);
  const nested = /^( *)[^\s#-][^\n]*:[ \t]*(#.*)?\r?\n\1 +- /m.test(content);
  return { indent, indentSeq: nested || !flush };
}

function simple(condition: string): boolean {
  return !/\bor\b/i.test(condition);
}

export class SigmaRule {
  private readonly docs: Document.Parsed[];
  private readonly format: { indent: number; indentSeq: boolean };

  private constructor(content: string) {
    this.docs = parseAllDocuments(content) as Document.Parsed[];
    const doc = this.docs[0];
    const problem = this.docs.flatMap((d) => d.errors)[0];
    if (problem) throw new SigmaEditError(`The rule has a YAML error: fix it first (${problem.message.split("\n")[0]})`);
    if (!doc || !isMap(doc.contents)) throw new SigmaEditError("The rule is not a YAML mapping");
    this.format = indentOf(content);
  }

  /** Read a rule. Throws a SigmaEditError when the text is not a YAML mapping. */
  static parse(content: string): SigmaRule {
    return new SigmaRule(content);
  }

  /** A new rule that matches events meeting every condition. */
  static create(options: { title: string; logsource?: Record<string, string>; conditions: Condition[]; level?: string; description?: string }): SigmaRule {
    const rule = new SigmaRule("title: placeholder\n");
    const doc = rule.doc;
    doc.set("title", options.title);
    doc.set("id", uuid());
    doc.set("status", "experimental");
    if (options.description) doc.set("description", options.description);
    doc.set("logsource", doc.createNode(options.logsource && Object.keys(options.logsource).length ? options.logsource : { product: "unknown" }));
    doc.set("detection", doc.createNode({ selection: detectionMap(options.conditions), condition: "selection" }));
    doc.set("level", options.level ?? "medium");
    return rule;
  }

  private get doc(): Document.Parsed {
    return this.docs[0];
  }

  /** The rule as YAML text. */
  toString(): string {
    const options = { ...this.format, lineWidth: 0, singleQuote: true };
    return this.docs.map((doc, i) => (i > 0 && !doc.directives?.docStart ? "---\n" : "") + doc.toString(options)).join("");
  }

  get title(): string | undefined {
    const title = this.doc.get("title");
    return typeof title === "string" ? title : undefined;
  }

  get id(): string | undefined {
    const id = this.doc.get("id");
    return typeof id === "string" && id.trim() ? id : undefined;
  }

  get logsource(): Record<string, string> {
    const node = this.doc.get("logsource");
    const value = isMap(node) ? (node.toJSON() as Record<string, unknown>) : {};
    return Object.fromEntries(Object.entries(value).filter((e): e is [string, string] => typeof e[1] === "string"));
  }

  /** The condition, or undefined when the rule has none or lists several. */
  get condition(): string | undefined {
    const condition = this.detection(false)?.get("condition");
    return typeof condition === "string" ? condition.trim() : undefined;
  }

  /** Every named part of the detection but the condition. */
  get selections(): Selection[] {
    const detection = this.detection(false);
    if (!detection) return [];
    return detection.items.flatMap((pair): Selection[] => {
      const name = isScalar(pair.key) ? String(pair.key.value) : "";
      if (!name || name === "condition" || name === "timeframe") return [];
      const node = pair.value;
      if (isMap(node)) return [{ name, kind: "map", groups: [this.items(node)], keywords: [] }];
      if (isSeq(node)) {
        const maps = node.items.filter(isMap);
        if (maps.length) return [{ name, kind: "list", groups: maps.map((m) => this.items(m)), keywords: [] }];
        return [{ name, kind: "keywords", groups: [], keywords: itemOf(name, node.toJSON()).values }];
      }
      return [];
    });
  }

  /** Every field the detection reads. */
  get fields(): string[] {
    return [...new Set(this.selections.flatMap((s) => s.groups.flat().map((i) => i.field)))];
  }

  private items(map: YAMLMap): DetectionItem[] {
    return map.items.flatMap((pair) =>
      isScalar(pair.key) ? [itemOf(String(pair.key.value), (pair.value as { toJSON(): unknown } | null)?.toJSON() ?? null)] : [],
    );
  }

  private detection(required: true): YAMLMap;
  private detection(required: false): YAMLMap | null;
  private detection(required: boolean): YAMLMap | null {
    const node = this.doc.get("detection");
    if (isMap(node)) return node;
    if (required) throw new SigmaEditError("The rule has no detection section");
    return null;
  }

  private selectionMap(name: string): YAMLMap {
    const node = this.detection(true).get(name);
    if (!isMap(node)) throw new SigmaEditError(`${name} is not a selection with fields`);
    return node;
  }

  /** The condition as text, for an edit that rewrites it. */
  private editableCondition(): string {
    const node = this.detection(true).get("condition");
    if (node === undefined || node === null || node === "") return "";
    if (typeof node !== "string") throw new SigmaEditError("The rule lists several conditions: add this one by hand");
    return node.trim();
  }

  private freeName(stem: string): string {
    const detection = this.detection(true);
    let name = stem;
    for (let n = 2; detection.has(name); n++) name = `${stem}_${n}`;
    return name;
  }

  /** Add a named selection above the condition, where selections sit. */
  private addSelection(name: string, conditions: Condition[]) {
    const detection = this.detection(true);
    const pair = this.doc.createPair(name, detectionMap(conditions));
    const at = detection.items.findIndex((p) => isScalar(p.key) && p.key.value === "condition");
    if (at >= 0) detection.items.splice(at, 0, pair as (typeof detection.items)[number]);
    else detection.items.push(pair as (typeof detection.items)[number]);
  }

  /**
   * Narrow the rule: events must meet these conditions as well. They join
   * the selection the condition names when it names one alone (`selection`,
   * `selection and not filter`), otherwise a new selection is and-ed on.
   * Returns the selection that holds them.
   */
  require(conditions: Condition[]): string {
    if (!conditions.length) throw new SigmaEditError("Nothing to add");
    const detection = this.detection(true);
    const condition = this.editableCondition();
    const lead = condition.match(/^([\w-]+)(\s+and\s+not\s+.+)?$/is)?.[1];
    const target = lead ? detection.get(lead) : undefined;
    const map = detectionMap(conditions);
    if (lead && isMap(target) && Object.keys(map).every((key) => !target.has(key) && !target.has(`${key}|all`))) {
      for (const [key, value] of Object.entries(map)) target.set(key, this.doc.createNode(value));
      return lead;
    }
    const name = this.freeName(conditions.length === 1 ? `selection_${conditions[0].field.toLowerCase().replace(/\W+/g, "_")}` : "selection_extra");
    this.addSelection(name, conditions);
    detection.set("condition", !condition ? name : simple(condition) ? `${condition} and ${name}` : `(${condition}) and ${name}`);
    return name;
  }

  /**
   * Widen the rule: events meeting these conditions match too, whatever the
   * rest of the rule says. Returns the new selection's name.
   */
  alternative(conditions: Condition[]): string {
    if (!conditions.length) throw new SigmaEditError("Nothing to add");
    const condition = this.editableCondition();
    const name = this.freeName("selection_alt");
    this.addSelection(name, conditions);
    this.detection(true).set("condition", !condition ? name : WORD.test(condition) ? `${condition} or ${name}` : `(${condition}) or ${name}`);
    return name;
  }

  /**
   * Drop events meeting these conditions, inside the rule (a `filter_*`
   * selection). For an exclusion that belongs to one environment, a filter
   * file is the better home: see exclusionFilter in fieldFilter.ts.
   */
  exclude(conditions: Condition[]): string {
    if (!conditions.length) throw new SigmaEditError("Nothing to exclude");
    const condition = this.editableCondition();
    if (!condition) throw new SigmaEditError("The rule has no condition to exclude from");
    const name = this.freeName(conditions.length === 1 ? `filter_${conditions[0].field.toLowerCase().replace(/\W+/g, "_")}` : "filter_extra");
    this.addSelection(name, conditions);
    // `not 1 of filter_*` already covers a new filter_ selection
    if (!/\bnot\s+1\s+of\s+filter_\*/i.test(condition)) {
      this.detection(true).set("condition", `${simple(condition) ? condition : `(${condition})`} and not ${name}`);
    }
    return name;
  }

  /** Let a field match one more value: `Image|endswith: [/curl, /wget]`. */
  addValue(selection: string, key: string, value: Value): this {
    const map = this.selectionMap(selection);
    if (!map.has(key)) throw new SigmaEditError(`${selection} has no ${key}`);
    const modifiers = key.split("|").slice(1);
    if (modifiers.includes("all")) throw new SigmaEditError(`${key} needs every value: a new value would narrow it`);
    const written = typeof value === "string" && !modifiers.includes("re") ? sigmaLiteral(value) : value;
    const node = map.get(key, true);
    if (isSeq(node)) {
      if (!node.items.some((item) => (isScalar(item) ? item.value : item) === written)) node.add(this.doc.createNode(written));
    } else {
      const current = isScalar(node) ? node.value : node;
      if (current !== written) map.set(key, this.doc.createNode([current, written]));
    }
    return this;
  }

  /** Test a field differently: `Image: x` to `Image|endswith: x`. Other modifiers on the key (`all`, `windash`) stay. */
  setModifier(selection: string, key: string, modifier: Modifier): string {
    const map = this.selectionMap(selection);
    const pair = map.items.find((p) => isScalar(p.key) && p.key.value === key);
    if (!pair || !isScalar(pair.key)) throw new SigmaEditError(`${selection} has no ${key}`);
    const [field, ...modifiers] = key.split("|");
    const kept = modifiers.filter((m) => !MODIFIERS.some((known) => known.id === m));
    const next = [field, ...(modifier === "equals" ? [] : [modifier]), ...kept].join("|");
    if (next !== key && map.has(next)) throw new SigmaEditError(`${selection} already has ${next}`);
    pair.key.value = next;
    return next;
  }

  /** Remove one field test from a selection. A selection left empty would match every event, so the last one stays. */
  removeItem(selection: string, key: string): this {
    const map = this.selectionMap(selection);
    if (!map.has(key)) throw new SigmaEditError(`${selection} has no ${key}`);
    if (map.items.length === 1) throw new SigmaEditError(`${key} is the only test in ${selection}: remove the selection from the condition instead`);
    map.delete(key);
    return this;
  }

  setCondition(condition: string): this {
    this.detection(true).set("condition", condition);
    return this;
  }

  setLogsource(logsource: Record<string, string>): this {
    this.doc.set("logsource", this.doc.createNode(logsource));
    return this;
  }

  /** Set a top-level key such as title, level or status. */
  set(key: string, value: Value | Value[]): this {
    this.doc.set(key, this.doc.createNode(value));
    return this;
  }

  /** Give the rule an id when it has none: filters and correlations refer to rules by id. */
  ensureId(): string {
    const existing = this.id;
    if (existing) return existing;
    const id = uuid();
    const contents = this.doc.contents as YAMLMap;
    const at = contents.items.findIndex((p) => isScalar(p.key) && p.key.value === "id");
    if (at >= 0) contents.set("id", id);
    else {
      const title = contents.items.findIndex((p) => isScalar(p.key) && p.key.value === "title");
      contents.items.splice(title + 1, 0, this.doc.createPair("id", id) as (typeof contents.items)[number]);
    }
    return id;
  }
}

/** Conditions as the YAML of one selection, for the clipboard. */
export function selectionYaml(conditions: Condition[], name = "selection"): string {
  const rule = SigmaRule.create({ title: "x", conditions });
  const detection = rule.toString().split("\n");
  const start = detection.findIndex((line) => line.startsWith("  selection:"));
  const end = detection.findIndex((line) => line.startsWith("  condition:"));
  return [`${name}:`, ...detection.slice(start + 1, end).map((line) => line.slice(2))].join("\n") + "\n";
}
