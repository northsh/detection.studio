/**
 * The page's one converter (Pyodide + pySigma) and one rsigma evaluator, shared
 * by every Studio workspace and every live example in the docs. Each runs in a
 * worker started by its first use: a Python runtime per workspace would cost
 * tens of megabytes for each one.
 */
import { shallowRef } from "vue";
import { SigmaConverter } from "@northsh/pysigma-node";
import { RsigmaEvaluator } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import { SIGMA_TARGETS } from "@/types/SIEMs";

let converter: SigmaConverter | null = null;
let evaluator: RsigmaEvaluator | null = null;

/** Whether the converter is idle and ready (false while it boots or installs a backend). */
export const converterReady = shallowRef(false);
/** Whether the evaluator's WASM module has loaded, or failed for good (evaluations then return the error). */
export const evaluatorReady = shallowRef(false);

/** A converter with a Python runtime of its own. Dispose of it after use. */
export const newConverter = (preload?: string) =>
  new SigmaConverter({
    worker: new Worker(new URL("@northsh/pysigma-node/worker", import.meta.url), { type: "module" }),
    targets: SIGMA_TARGETS,
    preloadTargets: preload ? [preload] : [],
  });

/**
 * The shared converter, or null while prerendering. `preload` is a target whose
 * backend is installed during boot, so its first conversion does not wait for a
 * separate install.
 */
export function getConverter(preload?: string): SigmaConverter | null {
  if (typeof Worker === "undefined") return null;
  if (!converter) {
    converter = newConverter(preload);
    converter.addReadinessListener((ready) => (converterReady.value = ready));
  }
  return converter;
}

/** The shared evaluator. It rejects work until `evaluatorReady`. */
export function getEvaluator(): RsigmaEvaluator {
  if (!evaluator) {
    evaluator = new RsigmaEvaluator();
    evaluator.addReadinessListener((ready) => (evaluatorReady.value = ready));
  }
  return evaluator;
}
