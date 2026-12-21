/**
 * rsigma WASM evaluator — manages a Web Worker that runs rsigma-eval
 * compiled to WebAssembly, providing Sigma rule evaluation against JSON events.
 */

export interface RsigmaFieldAnalysis {
  /** Fields referenced in the Sigma rule detection section (post-pipeline). */
  ruleFields: string[];
  /** Fields present in the dataset (union of all event keys). */
  dataFields: string[];
  /** Rule fields that do NOT exist in any event in the dataset. */
  missingFields: string[];
}

export interface RsigmaEvalResult {
  matches: RsigmaMatchedEvent[];
  stats: {
    totalMatches: number;
    totalRecords: number;
  };
  fieldAnalysis: RsigmaFieldAnalysis;
  error?: string;
}

export interface RsigmaMatchedEvent {
  /** The original event object. */
  event: Record<string, unknown>;
  /** Index of this event in the input array. */
  index: number;
  /** Which rule(s) matched this event. */
  matched_rules: RsigmaRuleMatch[];
}

export interface RsigmaRuleMatch {
  rule_title: string;
  rule_id: string | null;
  level: string | null;
  tags: string[];
  matched_selections: string[];
  matched_fields: { field: string; value: unknown }[];
}

/** A rule that fired during a replay through the correlation engine. */
export interface RsigmaFiring {
  /** Index of the event it fired on. A correlation fires on the event that completes its condition. */
  index: number;
  rule_title: string;
  rule_id: string | null;
  level: string | null;
  tags: string[];
  correlation_type?: string;
  /** Group-by fields and their values. */
  group_key?: [string, string][];
  /** The count, sum or average that met the condition. */
  aggregated_value?: number;
  timespan_secs?: number;
  /** The event a correlation fired on. */
  event?: Record<string, unknown>;
}

export interface RsigmaCorrelateResult {
  /** Matches of the detection rules, one per rule and event. */
  detections: RsigmaFiring[];
  correlations: RsigmaFiring[];
  totalRecords: number;
  /** Events with none of the timestamp fields: detection rules read them, correlation windows leave them out. */
  noTimestamp: number;
  error?: string;
}

const correlateError = (error: string): RsigmaCorrelateResult => ({ detections: [], correlations: [], totalRecords: 0, noTimestamp: 0, error });

type ReadinessListener = (ready: boolean) => void;

let nextRequestId = 0;

export class RsigmaEvaluator {
  private worker: Worker | null = null;
  private pending = new Map<number, { resolve: (v: RsigmaEvalResult) => void; reject: (e: Error) => void }>();
  private pendingCorrelate = new Map<number, (v: RsigmaCorrelateResult) => void>();
  private ready = false;
  /** Why the engine cannot run (the WASM module or the worker failed to load). */
  private fatalError: string | null = null;
  private readinessListeners: ReadinessListener[] = [];

  constructor() {
    // Use import.meta.env.SSR (a build-time constant) so Vite/Rollup can
    // dead-code-eliminate the Worker + new URL() expression from the SSR
    // bundle.  The previous `typeof Worker === "undefined"` guard only
    // worked at runtime — the SSR build still tried to resolve the worker
    // entry point inside `.vite-ssg-temp/` and failed with ModuleNotFound.
    if (import.meta.env.SSR || typeof Worker === "undefined") return;
    this.worker = new Worker(new URL("../../workers/rsigmaWorker.ts", import.meta.url), { type: "module" });
    this.worker.onmessage = this.onMessage.bind(this);
    this.worker.onerror = (e) => {
      console.error("[rsigma] Worker error:", e);
      this.fail(`rsigma worker failed: ${(e as ErrorEvent)?.message || "unknown error"}`);
    };
  }

  private static errorResult(error: string): RsigmaEvalResult {
    return {
      matches: [],
      stats: { totalMatches: 0, totalRecords: 0 },
      fieldAnalysis: { ruleFields: [], dataFields: [], missingFields: [] },
      error,
    };
  }

  /**
   * The engine cannot run: answer every pending and later evaluation with
   * the error, and settle readiness so callers stop waiting for it (they
   * then get the error from evaluate() instead of "still loading").
   */
  private fail(error: string) {
    if (this.fatalError) return;
    this.fatalError = error;
    for (const [, { resolve }] of this.pending) resolve(RsigmaEvaluator.errorResult(error));
    this.pending.clear();
    for (const [, resolve] of this.pendingCorrelate) resolve(correlateError(error));
    this.pendingCorrelate.clear();
    for (const listener of this.readinessListeners) listener(true);
  }

  private onMessage(event: MessageEvent) {
    const msg = event.data;

    if (msg.type === "ready") {
      this.ready = true;
      for (const listener of this.readinessListeners) listener(true);
      return;
    }

    // The worker reports a failed WASM initialisation with id -1
    if (msg.type === "error" && msg.id === -1) {
      this.fail(msg.error ?? "rsigma failed to initialise");
      return;
    }

    const correlated = this.pendingCorrelate.get(msg.id);
    if (correlated) {
      this.pendingCorrelate.delete(msg.id);
      const raw = msg.data ?? {};
      correlated(
        msg.type === "error"
          ? correlateError(msg.error)
          : {
              detections: raw.detections ?? [],
              correlations: raw.correlations ?? [],
              totalRecords: raw.total_records ?? 0,
              noTimestamp: raw.no_timestamp ?? 0,
              error: raw.error ?? undefined,
            },
      );
      return;
    }

    if (msg.type === "result" || msg.type === "error") {
      const pending = this.pending.get(msg.id);
      if (!pending) return;
      this.pending.delete(msg.id);

      const emptyFieldAnalysis: RsigmaFieldAnalysis = {
        ruleFields: [],
        dataFields: [],
        missingFields: [],
      };

      if (msg.type === "error") {
        pending.resolve({
          matches: [],
          stats: { totalMatches: 0, totalRecords: 0 },
          fieldAnalysis: emptyFieldAnalysis,
          error: msg.error,
        });
      } else {
        // Normalise the snake_case from Rust to camelCase for our interface.
        const raw = msg.data;
        const fa = raw.field_analysis;
        pending.resolve({
          matches: raw.matches ?? [],
          stats: {
            totalMatches: raw.stats?.total_matches ?? 0,
            totalRecords: raw.stats?.total_records ?? 0,
          },
          fieldAnalysis: {
            ruleFields: fa?.rule_fields ?? [],
            dataFields: fa?.data_fields ?? [],
            missingFields: fa?.missing_fields ?? [],
          },
          error: raw.error ?? undefined,
        });
      }
    }
  }

  /** Whether the WASM module has finished initializing. */
  get isReady(): boolean {
    return this.ready;
  }

  /** Register a listener that fires when readiness changes. Returns an unsubscribe function. */
  addReadinessListener(listener: ReadinessListener): () => void {
    this.readinessListeners.push(listener);
    // If already ready (or failed for good), fire immediately.
    if (this.ready || this.fatalError) listener(true);
    return () => {
      this.readinessListeners = this.readinessListeners.filter((l) => l !== listener);
    };
  }

  /**
   * Evaluate a Sigma rule (YAML) against a set of events.
   *
   * @param ruleYaml       One or more Sigma rules as YAML (multi-doc supported).
   * @param eventsJson     Events text. The WASM side auto-detects the format:
   *                       a single JSON object, a JSON array, NDJSON / JSONL,
   *                       or CSV (header row required).
   * @param pipelineYamls  Optional array of pipeline YAML strings for field mapping.
   * @param filterYamls    Optional array of Sigma filter rule YAML strings.
   */
  async evaluate(ruleYaml: string, eventsJson: string, pipelineYamls: string[] = [], filterYamls: string[] = []): Promise<RsigmaEvalResult> {
    if (!this.worker) {
      return {
        matches: [],
        stats: { totalMatches: 0, totalRecords: 0 },
        fieldAnalysis: { ruleFields: [], dataFields: [], missingFields: [] },
        error: "Worker not available (SSR environment)",
      };
    }

    if (this.fatalError) return RsigmaEvaluator.errorResult(this.fatalError);

    const id = nextRequestId++;
    // Serialize the arrays as JSON so the worker can pass them straight to WASM.
    const pipelineYamlsJson = JSON.stringify(pipelineYamls);
    const filterYamlsJson = JSON.stringify(filterYamls);
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker!.postMessage({
        type: "evaluate",
        id,
        ruleYaml,
        eventsJson,
        pipelineYamls: pipelineYamlsJson,
        filterYamls: filterYamlsJson,
      });
    });
  }

  /**
   * Replay events, in the order given, through rsigma's correlation engine.
   *
   * @param ruleYaml         The correlation rules and the rules they refer to, as multi-document YAML.
   * @param timestampFields  Event fields to read the time from. Empty uses `@timestamp`, `timestamp`, `EventTime`, `TimeCreated` and `eventTime`.
   */
  async correlate(
    ruleYaml: string,
    eventsJson: string,
    pipelineYamls: string[] = [],
    filterYamls: string[] = [],
    timestampFields: string[] = [],
  ): Promise<RsigmaCorrelateResult> {
    if (!this.worker) return correlateError("Worker not available (SSR environment)");
    if (this.fatalError) return correlateError(this.fatalError);
    const id = nextRequestId++;
    return new Promise((resolve) => {
      this.pendingCorrelate.set(id, resolve);
      this.worker!.postMessage({
        type: "correlate",
        id,
        ruleYaml,
        eventsJson,
        pipelineYamls: JSON.stringify(pipelineYamls),
        filterYamls: JSON.stringify(filterYamls),
        options: JSON.stringify({ timestamp_fields: timestampFields }),
      });
    });
  }

  /** Terminate the worker and release resources. */
  dispose() {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this.ready = false;
    for (const listener of this.readinessListeners) listener(false);
    // Reject any pending requests.
    for (const [, { reject }] of this.pending) {
      reject(new Error("Evaluator disposed"));
    }
    this.pending.clear();
    for (const [, resolve] of this.pendingCorrelate) resolve(correlateError("Evaluator disposed"));
    this.pendingCorrelate.clear();
  }
}
