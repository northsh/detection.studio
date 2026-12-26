import type { BackendDescriptionResult, PipelineExportResult, ConversionParams, EngineStatus, EngineConversionResult } from "../types";

/**
 * Abstraction over "where" the Pyodide engine runs. A transport may drive the
 * engine in-process (Node / browser main thread) or proxy to a Web Worker.
 */
export interface SigmaTransport {
  /** Subscribe to status updates. Returns an unsubscribe function. */
  addStatusListener(listener: (status: EngineStatus) => void): () => void;
  /** Fetch the current status. */
  getStatus(): Promise<EngineStatus>;
  /** Install a backend for the given target. */
  installBackend(target: string): Promise<{ success: boolean; error?: string }>;
  /** Convert a single rule. */
  convert(params: ConversionParams): Promise<EngineConversionResult>;
  /** List pipelines available for a target. */
  getAvailablePipelines(target: string): Promise<{ success: boolean; pipelines: string[]; error?: string }>;
  /** Describe a target's backend: formats, correlation methods, options. */
  describeBackend(target: string): Promise<BackendDescriptionResult>;
  /** Write a built-in pipeline out as editable YAML. */
  exportPipeline(target: string, name: string): Promise<PipelineExportResult>;
  /** URLs the engine has downloaded (Pyodide, wheels, package indexes). Only known for a worker. */
  resourceUrls?(): Promise<string[]>;
  /** Release any resources held by the transport. */
  dispose(): void;
}
