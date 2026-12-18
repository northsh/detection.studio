/**
 * One converter (Pyodide + pySigma) and one rsigma evaluator shared by every
 * live example in the docs, created the first time an example needs them.
 * The Studio keeps its own per workspace; the docs never touch those.
 */
import { shallowRef } from "vue";
import { SigmaConverter } from "@northsh/pysigma-node";
import { RsigmaEvaluator, type RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import { SIGMA_TARGETS } from "@/types/SIEMs";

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

/** "kusto@microsoft_xdr" → { target: "kusto", pipelines: ["microsoft_xdr"] } */
export function parseTarget(spec: string): { target: string; pipelines: string[] } {
  const [target, ...pipelines] = spec.trim().split("@");
  return { target, pipelines: pipelines.flatMap((p) => p.split("+")).filter(Boolean) };
}

export interface Conversion {
  query: string;
  error: string;
  ms: number;
}

/** Convert a rule for a target spec, with its named pipelines and any pipeline YAML. */
export async function convertRule(rule: string, spec: string, pipelineYaml = ""): Promise<Conversion> {
  const c = getConverter();
  if (!c) return { query: "", error: "", ms: 0 };
  const { target, pipelines } = parseTarget(spec);
  const started = performance.now();
  try {
    const result = await c.convert(rule, target, pipelines, pipelineYaml ? [pipelineYaml] : [], "", "default", "", {});
    const ms = Math.round(performance.now() - started);
    return result.error ? { query: "", error: result.error, ms } : { query: result.query ?? "", error: "", ms };
  } catch (e) {
    return { query: "", error: e instanceof Error ? e.message : String(e), ms: 0 };
  }
}

let evaluatorReady: Promise<void> = Promise.resolve();

/** Evaluate a rule against events (JSON array, object or NDJSON) with rsigma. */
export async function evaluateRule(rule: string, events: string, pipelineYaml = ""): Promise<RsigmaEvalResult | null> {
  if (typeof Worker === "undefined") return null;
  if (!evaluator) {
    const created = new RsigmaEvaluator();
    evaluator = created;
    // The worker rejects work until its WASM module has loaded
    evaluatorReady = new Promise<void>((resolve) => created.addReadinessListener(() => resolve()));
  }
  await evaluatorReady;
  return evaluator.evaluate(rule, events, pipelineYaml ? [pipelineYaml] : []);
}
