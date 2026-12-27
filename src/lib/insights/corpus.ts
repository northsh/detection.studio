/**
 * A rule beside the whole SigmaHQ repository: how common each of its fields is
 * for its log source, and which published rules look for the same things.
 */
import { versioned } from "@/lib/versioned";
import type { SigmaLogsource, SigmaRule } from "@/stores/SigmaBrowserStore";
import { nearest } from "@/lib/sigma/validatePipeline";
import { ruleAtoms, ruleFields, type RuleFacts } from "./atoms";

export interface FieldUse {
  field: string;
  /** SigmaHQ rules for the same log source that read it */
  rules: number;
  /** A common field with nearly the same name, when no rule uses this one */
  meant?: string;
}

export interface SimilarRule {
  rule: SigmaRule;
  /** 0 to 1. Rare values count for more than common ones */
  score: number;
  /** Values both rules look for, the rarest first */
  shared: string[];
}

export interface RuleComparison {
  /** SigmaHQ rules for the same log source, or 0 when there are too few to compare with */
  peers: number;
  fields: FieldUse[];
  similar: SimilarRule[];
  /** The SigmaHQ rule with the same id */
  upstream?: SigmaRule;
}

export interface ParsedRule {
  id?: string;
  title?: string;
  tags?: unknown;
  logsource?: SigmaLogsource;
  detection?: unknown;
}

const MIN_PEERS = 10;
const MIN_SCORE = 0.2;
/** Shorter values are part of too many others */
const PART = 6;
const isNumber = (v: string) => /^[\d.x]+$/.test(v);

export function createCorpus(index: SigmaRule[], facts: RuleFacts) {
  const N = index.length;
  const fieldId = new Map(facts.fields.map((f, i) => [f, i]));
  const valueId = new Map(facts.values.map((v, i) => [v, i]));
  const byId = new Map(index.map((r, i) => [r.id, i]));

  /** Rules that look for each value, whatever the field: Image and OriginalFileName often hold the same name */
  const rulesWith: number[][] = facts.values.map(() => []);
  const fieldsOf: Set<number>[] = [];
  const valuesOf: Set<number>[] = [];
  facts.rules.forEach((pairs, rule) => {
    const fields = new Set<number>();
    const values = new Set<number>();
    for (let i = 0; i < pairs.length; i += 2) {
      fields.add(pairs[i]);
      values.add(pairs[i + 1]);
    }
    fieldsOf.push(fields);
    valuesOf.push(values);
    for (const v of values) rulesWith[v].push(rule);
  });
  const weight = (rules: number) => Math.log((N + 1) / (rules + 1)) ** 2;
  const weights = rulesWith.map((r) => weight(r.length));
  const size = valuesOf.map((values) => [...values].reduce((sum, v) => sum + weights[v], 0));

  function peersOf(logsource: SigmaLogsource = {}): number[] {
    const { product, category, service } = logsource;
    if (!product && !category && !service) return [];
    return index.flatMap((r, i) => {
      const l = r.logsource ?? {};
      const same = l.product === product && l.category === category && l.service === service;
      return same ? [i] : [];
    });
  }

  function compare(rule: ParsedRule): RuleComparison {
    const same = peersOf(rule.logsource);
    const peers = same.length >= MIN_PEERS ? same : [];
    const counts = new Map<number, number>();
    for (const p of peers) for (const f of fieldsOf[p]) counts.set(f, (counts.get(f) ?? 0) + 1);
    const common = [...counts].filter(([f, n]) => n >= 3 && facts.fields[f]).map(([f]) => facts.fields[f]);
    const fields = ruleFields(rule.detection).map((field): FieldUse => {
      const rules = counts.get(fieldId.get(field) ?? -1) ?? 0;
      const meant = !rules && peers.length ? (common.find((f) => f.toLowerCase() === field.toLowerCase()) ?? nearest(field, common)) : undefined;
      return { field, rules, ...(meant && { meant }) };
    });

    const wanted = [...new Set(ruleAtoms(rule.detection).map((a) => a.value))];
    const upstream = rule.id ? byId.get(rule.id) : undefined;
    let own = 0;
    /** For each rule: what it has in common, as the published value and its weight, by the value wanted here */
    const overlap = new Map<number, Map<string, [value: number, weight: number]>>();
    for (const value of wanted) {
      const exact = valueId.get(value);
      own += exact === undefined ? weight(0) : weights[exact];
      const found: [number, number][] = exact === undefined ? [] : [[exact, weights[exact]]];
      // "sekurlsa" and "sekurlsa::logonpasswords" look for the same thing, in part
      if (value.length >= PART && !isNumber(value))
        facts.values.forEach((v, id) => {
          if (id !== exact && v.length >= PART && !isNumber(v) && (v.includes(value) || value.includes(v))) found.push([id, weights[id] / 2]);
        });
      for (const [id, w] of found)
        for (const r of rulesWith[id]) {
          const shared = overlap.get(r) ?? new Map();
          if (w > (shared.get(value)?.[1] ?? 0)) shared.set(value, [id, w]);
          overlap.set(r, shared);
        }
    }
    const similar = [...overlap]
      // An event ID alone says which log it is, not what is looked for
      .filter(([r, shared]) => r !== upstream && [...shared.values()].some(([id]) => facts.values[id].length >= 4 && !isNumber(facts.values[id])))
      .map(([r, shared]) => ({ r, shared: [...shared.values()].sort((a, b) => b[1] - a[1]) }))
      .map(({ r, shared }) => {
        const both = shared.reduce((sum, [, w]) => sum + w, 0);
        // A long list of tools that holds all of this rule's values covers it, however long it is
        return { r, shared, score: Math.min(1, Math.max(both / Math.sqrt(own * size[r] || 1), (0.7 * both) / (own || 1))) };
      })
      .filter((s) => s.score >= MIN_SCORE)
      .sort((a, b) => b.score - a.score)
      .slice(0, 8)
      .map(({ r, score, shared }) => ({ rule: index[r], score, shared: [...new Set(shared.map(([id]) => facts.values[id]))] }));
    return { peers: peers.length, fields, similar, ...(upstream !== undefined && { upstream: index[upstream] }) };
  }

  return { compare, size: N };
}

export type Corpus = ReturnType<typeof createCorpus>;

let corpus: Promise<Corpus> | undefined;
/** Loads with the first panel that asks for it: 0.8 MB compressed */
export function loadCorpus(): Promise<Corpus> {
  if (!corpus) {
    const get = async (name: string) => {
      const res = await fetch(versioned(`${import.meta.env.BASE_URL}${name}`));
      if (!res.ok) throw new Error(`${name} did not load (${res.status})`);
      return res.json();
    };
    corpus = Promise.all([get("sigma-rules-index.json"), get("sigma-rules-facts.json")]).then(([index, facts]) =>
      // SigmaHQ's detection rules come first, in step with the facts. The others are no measure of what is usual
      createCorpus(
        index.filter((r: SigmaRule) => !r.source && r.path.startsWith("rules/")),
        facts,
      ),
    );
    corpus.catch(() => (corpus = undefined));
  }
  return corpus;
}
