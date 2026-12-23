/**
 * One converter (Pyodide + pySigma) and one rsigma evaluator shared by every
 * live example in the docs, created the first time an example needs them.
 * The Studio keeps its own per workspace; the docs never touch those.
 */
import { shallowRef } from "vue";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { SigmaConverter } from "@northsh/pysigma-node";
import { RsigmaEvaluator, type RsigmaCorrelateResult, type RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import { SIGMA_TARGETS } from "@/types/SIEMs";
import { correlateEvents, type ReplayEvent } from "@/lib/docsReplay";

let converter: SigmaConverter | null = null;
let evaluator: RsigmaEvaluator | null = null;

/** Whether the converter has finished booting (Pyodide loaded). */
export const converterReady = shallowRef(false);

function getConverter(): SigmaConverter | null {
  if (typeof Worker === "undefined") return null;
  if (!converter) {
    converter = new SigmaConverter({
      worker: new Worker(new URL("@northsh/pysigma-node/worker", import.meta.url), { type: "module" }),
      targets: SIGMA_TARGETS,
    });
    converter.addReadinessListener((ready) => (converterReady.value = ready));
  }
  return converter;
}

/** Start loading the converter (on first sight of a live example). */
export function warmUp() {
  getConverter();
}

export { parseTarget } from "@/lib/docsTarget";

export interface Conversion {
  query: string;
  error: string;
  ms: number;
}

/**
 * A Python traceback reduced to its exception, on one line. Some messages run
 * over several lines (the Kusto backend lists every valid field on the line
 * after "Invalid SigmaDetectionItem field name encountered: Computer"), so
 * reading only the last line would show the field list instead of the cause.
 */
export function conversionError(error: string): string {
  const lines = error.trim().split("\n");
  let start = -1;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (/^[A-Za-z_][\w.]*(Error|Exception|Warning)\b/.test(lines[i])) {
      start = i;
      break;
    }
  }
  if (start < 0) return error;
  return lines
    .slice(start)
    .map((l) => l.trim())
    .filter(Boolean)
    .join(" ");
}

/**
 * Convert a rule for a target with named (built-in) pipelines and pipeline
 * YAML documents, applied in that order of priority by pySigma.
 */
export async function convertRule(
  rule: string,
  target: string,
  pipelines: string[],
  pipelineYamls: string[],
  filterYamls: string[] = [],
  format = "default",
): Promise<Conversion> {
  const c = getConverter();
  if (!c) return { query: "", error: "", ms: 0 };
  const started = performance.now();
  try {
    // Several filters travel as one multi-document YAML string
    const result = await c.convert(rule, target, pipelines, pipelineYamls, filterYamls.join("\n---\n"), format, "", {});
    const ms = Math.round(performance.now() - started);
    return result.error ? { query: "", error: conversionError(result.error), ms } : { query: result.query ?? "", error: "", ms };
  } catch (e) {
    return { query: "", error: e instanceof Error ? e.message : String(e), ms: 0 };
  }
}

export interface ExportedPipeline {
  yaml: string;
  /** Python-only steps the YAML leaves out */
  skipped: string[];
  error: string;
}

const exported = new Map<string, Promise<ExportedPipeline>>();

/** A built-in pipeline as editable YAML (cached per target and name). */
export function exportPipeline(target: string, name: string): Promise<ExportedPipeline> {
  const key = `${target}:${name}`;
  let pending = exported.get(key);
  if (!pending) {
    const c = getConverter();
    pending = c
      ? c.exportPipeline(target, name).then(
          (r) => ({ yaml: r.yaml ?? "", skipped: r.skipped ?? [], error: r.success ? "" : (r.error ?? "Could not export the pipeline") }),
          (e) => ({ yaml: "", skipped: [], error: e instanceof Error ? e.message : String(e) }),
        )
      : Promise.resolve({ yaml: "", skipped: [], error: "The converter needs a browser" });
    exported.set(key, pending);
  }
  return pending;
}

let evaluatorReady: Promise<void> = Promise.resolve();

/** The shared evaluator, once its WASM module has loaded. */
async function readyEvaluator(): Promise<RsigmaEvaluator> {
  if (!evaluator) {
    const created = new RsigmaEvaluator();
    evaluator = created;
    // The worker rejects work until its WASM module has loaded
    evaluatorReady = new Promise<void>((resolve) => created.addReadinessListener(() => resolve()));
  }
  const current = evaluator;
  await evaluatorReady;
  return current;
}

/** Evaluate a rule against events (JSON array, object or NDJSON) with rsigma. */
export async function evaluateRule(rule: string, events: string, pipelineYamls: string[] = [], filterYamls: string[] = []): Promise<RsigmaEvalResult | null> {
  if (typeof Worker === "undefined") return null;
  const pipelines = pipelineYamls.map((p) => resolveRuleAttributes(p, rule));
  return (await readyEvaluator()).evaluate(rule, events, pipelines, filterYamls);
}

/** Replay timed events through a correlation rule and the rules it counts, in one YAML file, with rsigma. */
export async function correlateRule(
  rule: string,
  events: ReplayEvent[],
  pipelineYamls: string[] = [],
  filterYamls: string[] = [],
): Promise<RsigmaCorrelateResult | null> {
  if (typeof Worker === "undefined") return null;
  const engine = await readyEvaluator();
  const pipelines = pipelineYamls.map((p) => resolveRuleAttributes(p, rule));
  return correlateEvents(rule, events, (rows) => engine.correlate(rule, JSON.stringify(rows), pipelines, filterYamls));
}

type Item = {
  rule_conditions?: { type?: string; attribute?: string; value?: unknown; op?: string }[];
  rule_cond_op?: string;
  rule_cond_expr?: string;
  rule_cond_not?: boolean;
};

/**
 * rsigma's `rule_attribute` condition only reads a few built-in fields (level,
 * status, title...), so a pipeline scoped by `scope` or a custom attribute
 * never applies there, while pySigma applies it. For the docs' test events we
 * decide those conditions here, the way pySigma would, and hand rsigma a
 * pipeline without them: items whose attributes match keep running, the rest
 * are dropped. Items that combine conditions with "or" or an expression are
 * left as they are.
 */
export function resolveRuleAttributes(pipelineYaml: string, ruleYaml: string): string {
  if (!pipelineYaml.includes("rule_attribute")) return pipelineYaml;
  let pipeline: Record<string, unknown>;
  let rule: Record<string, unknown>;
  try {
    pipeline = parseYaml(pipelineYaml);
    rule = parseYaml(ruleYaml.split(/^---$/m)[0]);
  } catch {
    return pipelineYaml;
  }
  if (!pipeline || typeof pipeline !== "object" || !rule || typeof rule !== "object") return pipelineYaml;

  const matches = (c: NonNullable<Item["rule_conditions"]>[number]) => {
    const actual = rule[c.attribute ?? ""];
    const op = c.op ?? "eq";
    if (Array.isArray(actual)) {
      if (op === "in") return actual.includes(c.value);
      if (op === "not_in") return !actual.includes(c.value);
      return op === "ne";
    }
    if (actual === undefined) return false;
    if (op === "eq") return String(actual) === String(c.value);
    if (op === "ne") return String(actual) !== String(c.value);
    return false;
  };

  let changed = false;
  for (const section of ["transformations", "postprocessing", "finalizers"]) {
    const items = pipeline[section];
    if (!Array.isArray(items)) continue;
    pipeline[section] = items.flatMap((item: Item) => {
      const conditions = item?.rule_conditions;
      if (!Array.isArray(conditions) || item.rule_cond_expr || item.rule_cond_op === "or") return [item];
      const attributes = conditions.filter((c) => c?.type === "rule_attribute");
      if (!attributes.length || (item.rule_cond_not && attributes.length < conditions.length)) return [item];
      changed = true;
      const applies = attributes.every(matches) !== Boolean(item.rule_cond_not);
      if (!applies) return [];
      const rest = conditions.filter((c) => c?.type !== "rule_attribute");
      const { rule_conditions: _drop, ...kept } = item;
      return [rest.length ? { ...kept, rule_conditions: rest } : kept];
    });
  }
  return changed ? stringifyYaml(pipeline) : pipelineYaml;
}
