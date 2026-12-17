import type { BackendDescriptionResult, PipelineExportResult, ConversionParams, EngineStatus, PyodideSigmaOptions } from "../types";
import type { DirectTransport } from "./directTransport";
import type { SigmaTransport } from "./transport";

/**
 * In-process transport that loads the engine with a dynamic `import()`.
 *
 * The engine module carries the Python source and the bundled native wheels
 * (~1 MB). Loading it lazily means importing {@link SigmaConverter} only costs
 * that when an in-process engine is actually created; browser apps that pass a
 * `worker` never download it on the main thread.
 */
export class LazyDirectTransport implements SigmaTransport {
    private readonly transport: Promise<DirectTransport>;
    private readonly listeners = new Set<(status: EngineStatus) => void>();
    private lastStatus: EngineStatus = {
        ready: false,
        pyodideReady: false,
        installedBackends: [],
    };
    private disposed = false;

    constructor(options: PyodideSigmaOptions = {}) {
        this.transport = import("./directTransport").then(({ DirectTransport }) => {
            const transport = new DirectTransport(options);
            transport.addStatusListener((status) => {
                this.lastStatus = status;
                this.listeners.forEach((l) => l(status));
            });
            if (this.disposed) transport.dispose();
            return transport;
        });
        // Load failures surface through the method calls below.
        this.transport.catch(() => undefined);
    }

    addStatusListener(listener: (status: EngineStatus) => void): () => void {
        this.listeners.add(listener);
        listener(this.lastStatus);
        return () => this.listeners.delete(listener);
    }

    async getStatus(): Promise<EngineStatus> {
        return (await this.transport).getStatus();
    }

    async installBackend(target: string): Promise<{ success: boolean; error?: string }> {
        return (await this.transport).installBackend(target);
    }

    async convert(
        params: ConversionParams,
    ): Promise<{ result?: string; error?: string; success?: boolean }> {
        return (await this.transport).convert(params);
    }

    async getAvailablePipelines(
        target: string,
    ): Promise<{ success: boolean; pipelines: string[]; error?: string }> {
        return (await this.transport).getAvailablePipelines(target);
    }

    async describeBackend(target: string): Promise<BackendDescriptionResult> {
        return (await this.transport).describeBackend(target);
    }

    async exportPipeline(target: string, name: string): Promise<PipelineExportResult> {
        return (await this.transport).exportPipeline(target, name);
    }

    dispose(): void {
        this.disposed = true;
        this.listeners.clear();
        void this.transport.then((t) => t.dispose(), () => undefined);
    }
}
