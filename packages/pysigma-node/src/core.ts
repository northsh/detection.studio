import type { PyodideInterface } from "pyodide";
import pythonSource from "./python/sigma_converter.py";
import { BUNDLED_WHEELS, installBundledWheels, resolveBundledRequirements } from "./native-packages";
import {
    DEFAULT_PYSIGMA_STACKS,
    DEFAULT_SIGMA_TARGETS,
    DEFAULT_STACK,
    backendNameFromPackage,
} from "./targets";

/** The raw Python source executed inside Pyodide (inlined at build time). */
export const SIGMA_CONVERTER_PY: string = pythonSource;
import type {
    BackendDescription,
    BackendDescriptionResult,
    PipelineExportResult,
    ConversionParams,
    EngineStatus,
    PyodideSigmaOptions,
    PySigmaStack,
    SigmaTarget, EngineConversionResult, FieldMapping } from "./types";

/** pySigma version of the default stack. */
export const DEFAULT_PYSIGMA_VERSION = DEFAULT_PYSIGMA_STACKS[DEFAULT_STACK].pysigma;

/** Pipeline packages of the default stack. */
export const DEFAULT_PIPELINE_PACKAGES = DEFAULT_PYSIGMA_STACKS[DEFAULT_STACK].pipelines;

/**
 * Python that records which distributions exist before any pySigma stack is
 * installed (Pyodide's own packages, micropip and the bundled wheels).
 */
const SNAPSHOT_BASE_PY = `
from importlib.metadata import distributions
_pysigma_node_base = {(d.metadata["Name"] or "").lower().replace("_", "-") for d in distributions()}
`;

/**
 * Python run before switching pySigma stacks. Stacks pin conflicting versions
 * of shared dependencies (e.g. pySigma 0.11 needs packaging<25, 2.x needs
 * packaging>=26.4) and micropip will not downgrade, so remove every
 * distribution installed since the base snapshot — pySigma, backends,
 * pipelines and their dependencies — and forget their imported modules.
 * Returns the distribution names to uninstall.
 */
const UNLOAD_STACK_PY = `
import sys
from importlib.metadata import distributions, packages_distributions
def _canon(name):
    return (name or "").lower().replace("_", "-")
_remove = sorted({
    d.metadata["Name"] for d in distributions()
    if _canon(d.metadata["Name"]) not in _pysigma_node_base
})
_removed = {_canon(n) for n in _remove}
_tops = {
    top for top, dists in packages_distributions().items()
    if any(_canon(d) in _removed for d in dists)
}
for _m in [m for m in sys.modules if m.split(".")[0] in _tops]:
    del sys.modules[_m]
_remove
`;

/** Distribution names of the bundled wheels (part of the base environment). */
const BUNDLED_DISTRIBUTIONS = ["jq", "google-re2", "pyyaml"];

/** True when running in a browser-like environment. */
const IS_BROWSER =
    typeof window !== "undefined" || typeof importScripts !== "undefined";

/**
 * Framework-agnostic engine that runs the Python pySigma library inside Pyodide.
 *
 * This class drives Pyodide directly and works in any JavaScript runtime that
 * can load the `pyodide` package — Node.js, Deno/Bun, a browser main thread, or
 * a Web Worker. For browsers, prefer running it inside a Worker (see the
 * `@northsh/pysigma-node/worker` entry) to keep the UI thread responsive.
 */
export class PyodideSigmaEngine {
    private pyodide: PyodideInterface | null = null;
    private readonly installedBackends = new Set<string>();
    private pythonModuleLoaded = false;
    private sigmaNamespace: any = null;
    private bootstrapPromise: Promise<void> | null = null;

    private readonly targets: Map<string, SigmaTarget>;
    private readonly preloadTargets: string[];
    /** Set once bootstrap has resolved its single install (preloads included). */
    private bootInstallStarted = false;
    private readonly stacks: Record<string, PySigmaStack>;
    private activeStack: string | null = null;
    /** Serialises installs and stack switches; micropip is not re-entrant. */
    private installQueue: Promise<unknown> = Promise.resolve();
    private readonly indexURL?: string;
    private readonly onStatus?: (status: EngineStatus) => void;

    private status: EngineStatus = {
        ready: false,
        pyodideReady: false,
        installedBackends: [],
    };

    constructor(options: PyodideSigmaOptions = {}) {
        this.targets = options.targets ?? DEFAULT_SIGMA_TARGETS;
        const stacks = { ...(options.stacks ?? DEFAULT_PYSIGMA_STACKS) };
        const base = stacks[DEFAULT_STACK];
        if (!base) throw new Error(`pySigma stacks must define "${DEFAULT_STACK}"`);
        stacks[DEFAULT_STACK] = {
            pysigma: options.pysigmaVersion ?? base.pysigma,
            pipelines: options.pipelinePackages ?? base.pipelines,
        };
        this.stacks = stacks;
        this.preloadTargets = [];
        this.addPreloads(options.preloadTargets ?? []);
        this.indexURL = options.indexURL;
        this.onStatus = options.onStatus;
    }

    /** Current engine status snapshot. */
    getStatus(): EngineStatus {
        return { ...this.status, installedBackends: Array.from(this.installedBackends) };
    }

    /** True once Pyodide, pySigma and the Python module are loaded. */
    isReady(): boolean {
        return this.status.ready;
    }

    private updateStatus(patch: Partial<EngineStatus>): void {
        this.status = {
            ...this.status,
            ...patch,
            installedBackends: Array.from(this.installedBackends),
        };
        this.onStatus?.(this.status);
    }

    /**
     * Load Pyodide, install pySigma + pipelines and the Python module.
     * Safe to call multiple times — initialisation runs once.
     */
    async init(): Promise<void> {
        if (!this.bootstrapPromise) {
            this.bootstrapPromise = this.bootstrap();
        }
        return this.bootstrapPromise;
    }

    private async bootstrap(): Promise<void> {
        try {
            this.updateStatus({ ready: false, pyodideReady: false });

            const { loadPyodide, version } = await import("pyodide");
            const indexURL =
                this.indexURL ??
                (IS_BROWSER
                    ? `https://cdn.jsdelivr.net/pyodide/v${version}/full/`
                    : undefined);

            this.pyodide = await loadPyodide({
                ...(indexURL ? { indexURL } : {}),
                convertNullToNone: true,
                // Fetched while the runtime boots rather than afterwards.
                packages: ["micropip"],
            });

            // Snapshot the base environment before anything stack-specific lands,
            // so stack switches know what to remove. The bundled wheels (jq,
            // google-re2, PyYAML) belong to the base, so record their names too.
            this.pyodide.runPython(SNAPSHOT_BASE_PY, { globals: this.engineGlobals() });
            this.engineGlobals().get("_pysigma_node_base").update(this.pyodide.toPy(BUNDLED_DISTRIBUTIONS));

            // One micropip resolution for everything needed before the first
            // conversion: the native wheels bundled with this package, the
            // default pySigma stack and any preloaded backends.
            const stack = this.stacks[DEFAULT_STACK];
            this.bootInstallStarted = true;
            const preload = this.preloadTargets.flatMap((id) => {
                const t = this.targets.get(id)!;
                return t.requirement ?? t.backend;
            });
            const bundled = resolveBundledRequirements(preload);
            await installBundledWheels(
                this.pyodide,
                [...BUNDLED_WHEELS, ...bundled.wheels],
                [`pysigma==${stack.pysigma}`, ...stack.pipelines, ...bundled.requirements],
            );
            this.activeStack = DEFAULT_STACK;
            this.preloadTargets.forEach((id) => this.installedBackends.add(id));
            this.updateStatus({ stack: DEFAULT_STACK, pysigmaVersion: stack.pysigma });

            this.updateStatus({ pyodideReady: true });
            await this.loadPythonModule();
            this.updateStatus({ ready: true });
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            this.updateStatus({ ready: false, pyodideReady: false, error: message });
            throw error;
        }
    }

    private addPreloads(targets: readonly string[]): string[] {
        const fresh = targets.filter(
            (id) =>
                this.targets.get(id)?.backend &&
                this.stackFor(id) === DEFAULT_STACK &&
                !this.preloadTargets.includes(id),
        );
        this.preloadTargets.push(...fresh);
        return fresh;
    }

    /**
     * Ask for backends to be installed ahead of their first use. Before
     * bootstrap reaches its install step they join that single resolution;
     * afterwards they are installed in the background.
     */
    preload(targets: readonly string[]): void {
        const fresh = this.addPreloads(targets);
        if (this.bootInstallStarted) {
            for (const id of fresh) {
                void this.installBackend(id).catch(() => undefined);
            }
        }
    }

    /** Install a stack's pySigma and pipelines into a clean environment. */
    private async installStack(key: string): Promise<void> {
        const stack = this.stacks[key];
        if (!stack) throw new Error(`Unknown pySigma stack '${key}'`);
        const micropip = this.pyodide!.pyimport("micropip");
        try {
            await micropip.install([`pysigma==${stack.pysigma}`, ...stack.pipelines]);
        } finally {
            micropip.destroy();
        }
        this.activeStack = key;
        this.updateStatus({ stack: key, pysigmaVersion: stack.pysigma });
    }

    /**
     * Make `key` the installed pySigma stack. Switching uninstalls the current
     * pySigma, its backends and pipelines; backends are reinstalled on demand.
     */
    private async ensureStack(key: string): Promise<void> {
        if (this.activeStack === key) return;
        const micropip = this.pyodide!.pyimport("micropip");
        try {
            const names = this.pyodide!.runPython(UNLOAD_STACK_PY, {
                globals: this.engineGlobals(),
            });
            try {
                if (names.length > 0) micropip.uninstall(names);
            } finally {
                names.destroy?.();
            }
        } finally {
            micropip.destroy();
        }
        this.installedBackends.clear();
        this.activeStack = null;
        this.pythonModuleLoaded = false;
        await this.installStack(key);
        await this.loadPythonModule();
    }

    /** Python globals private to the engine (stack bookkeeping). */
    private engineNamespace: any = null;
    private engineGlobals(): any {
        this.engineNamespace ??= this.pyodide!.globals.get("dict")();
        return this.engineNamespace;
    }

    /** Run `task` after every previously queued install/switch has settled. */
    private serialise<T>(task: () => Promise<T>): Promise<T> {
        const run = this.installQueue.then(task, task);
        this.installQueue = run.catch(() => undefined);
        return run;
    }

    private stackFor(target: string): string {
        return this.targets.get(target)?.stack ?? DEFAULT_STACK;
    }

    private async loadPythonModule(): Promise<void> {
        if (!this.pyodide) throw new Error("Pyodide is not initialised");

        if (!this.sigmaNamespace) {
            this.sigmaNamespace = this.pyodide.globals.get("dict")();
        }
        this.pyodide.runPython(SIGMA_CONVERTER_PY, { globals: this.sigmaNamespace });
        this.pythonModuleLoaded = true;
    }

    /**
     * Install the pySigma backend package required for the given target.
     */
    async installBackend(target: string): Promise<{ success: boolean; error?: string }> {
        await this.init();
        return this.serialise(() => this.installBackendNow(target));
    }

    private async installBackendNow(
        target: string,
    ): Promise<{ success: boolean; error?: string }> {
        const targetInfo = this.targets.get(target);
        if (!targetInfo?.backend) {
            return { success: false, error: `No backend found for target '${target}'` };
        }
        if (this.activeStack === this.stackFor(target) && this.installedBackends.has(target)) {
            return { success: true };
        }

        try {
            this.updateStatus({ ready: false });
            await this.ensureStack(this.stackFor(target));
            const bundled = resolveBundledRequirements(
                [targetInfo.requirement ?? targetInfo.backend].flat(),
            );
            await installBundledWheels(this.pyodide!, bundled.wheels, bundled.requirements);
            this.installedBackends.add(target);

            // Re-run the module so plugin autodiscovery picks up the new backend.
            await this.loadPythonModule();
            this.updateStatus({ ready: true });
            return { success: true };
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            this.updateStatus({
                ready: this.pythonModuleLoaded,
                error: `Error installing backend '${target}': ${message}`,
            });
            return { success: false, error: message };
        }
    }

    /**
     * Convert a single Sigma rule. Installs the backend on demand.
     */
    async convert(
        params: ConversionParams,
    ): Promise<EngineConversionResult> {
        await this.init();
        // Install and convert as one queued step so a concurrent request for a
        // target on another pySigma stack cannot swap pySigma in between.
        return this.serialise(() => this.convertNow(params));
    }

    private async convertNow(
        params: ConversionParams,
    ): Promise<EngineConversionResult> {

        const {
            rule,
            target,
            pipelines = [],
            pipelineYmls = [],
            filterYml = "",
            correlationMethod = "",
            backendOptions = {},
        } = params;
        // Callers often pass "" for "no preference".
        const format = params.format || "default";

        if (this.activeStack !== this.stackFor(target) || !this.installedBackends.has(target)) {
            const install = await this.installBackendNow(target);
            if (!install.success) {
                return { error: install.error, success: false };
            }
        }

        if (!this.pythonModuleLoaded) {
            await this.loadPythonModule();
        }

        try {
            const pythonParams = {
                rule,
                target: this.targets.get(target)?.plugin ?? target,
                target_id: target,
                pipeline_names: pipelines || [],
                pipeline_ymls: pipelineYmls || [],
                filter_yml: filterYml || null,
                format,
                correlation_method: correlationMethod || null,
                backend_options: backendOptions || {},
            };

            const convertParams = this.pyodide!.toPy(pythonParams);
            this.sigmaNamespace.update(convertParams);

            const result = this.pyodide!.runPython(
                `convert_rule(
                    rule,
                    target,
                    pipeline_names=pipeline_names,
                    pipeline_ymls=pipeline_ymls,
                    filter_yml=filter_yml,
                    correlation_method=correlation_method,
                    format=format,
                    backend_options=backend_options,
                    target_id=target_id
                )`,
                { globals: this.sigmaNamespace },
            );
            const fieldsProxy = this.pyodide!.runPython("last_fields()", { globals: this.sigmaNamespace });
            const fields = fieldsProxy.toJs({ dict_converter: Object.fromEntries }) as FieldMapping[];
            fieldsProxy.destroy?.();
            return { result, success: true, fields };
        } catch (error) {
            return {
                error: error instanceof Error ? error.message : String(error),
                success: false,
            };
        }
    }

    /**
     * Describe a target's backend: its output formats, correlation methods
     * and options. Installs the backend first if needed.
     */
    async describeBackend(target: string): Promise<BackendDescriptionResult> {
        await this.init();
        return this.serialise(() => this.describeBackendNow(target));
    }

    private async describeBackendNow(target: string): Promise<BackendDescriptionResult> {
        try {
            if (this.activeStack !== this.stackFor(target) || !this.installedBackends.has(target)) {
                const install = await this.installBackendNow(target);
                if (!install.success) {
                    return { success: false, error: install.error };
                }
            }
            if (!this.pythonModuleLoaded) {
                await this.loadPythonModule();
            }
            const proxy = this.pyodide!.runPython(
                `describe_backend(${JSON.stringify(this.targets.get(target)?.plugin ?? target)})`,
                { globals: this.sigmaNamespace },
            );
            const raw = proxy.toJs({ dict_converter: Object.fromEntries }) as {
                formats: Record<string, string>;
                correlation_methods: Record<string, string>;
                options: BackendDescription["options"];
            };
            proxy.destroy?.();
            return {
                success: true,
                description: {
                    formats: raw.formats,
                    correlationMethods: raw.correlation_methods,
                    options: raw.options,
                },
            };
        } catch (error) {
            return { success: false, error: error instanceof Error ? error.message : String(error) };
        }
    }

    /**
     * Write a built-in pipeline out as editable YAML. Installs the target's
     * backend first, since that is where its pipelines live.
     */
    async exportPipeline(target: string, name: string): Promise<PipelineExportResult> {
        await this.init();
        return this.serialise(() => this.exportPipelineNow(target, name));
    }

    private async exportPipelineNow(target: string, name: string): Promise<PipelineExportResult> {
        try {
            if (this.activeStack !== this.stackFor(target) || !this.installedBackends.has(target)) {
                const install = await this.installBackendNow(target);
                if (!install.success) {
                    return { success: false, error: install.error };
                }
            }
            if (!this.pythonModuleLoaded) {
                await this.loadPythonModule();
            }
            const proxy = this.pyodide!.runPython(`export_pipeline(${JSON.stringify(name)})`, {
                globals: this.sigmaNamespace,
            });
            const raw = proxy.toJs({ dict_converter: Object.fromEntries }) as { yaml: string; skipped: string[] };
            proxy.destroy?.();
            return { success: true, yaml: raw.yaml, skipped: raw.skipped };
        } catch (error) {
            return { success: false, error: error instanceof Error ? error.message : String(error) };
        }
    }

    /**
     * List pipelines available for the given target, filtered by backend
     * compatibility.
     */
    async getAvailablePipelines(
        target: string,
    ): Promise<{ success: boolean; pipelines: string[]; error?: string }> {
        await this.init();
        return this.serialise(() => this.getAvailablePipelinesNow(target));
    }

    private async getAvailablePipelinesNow(
        target: string,
    ): Promise<{ success: boolean; pipelines: string[]; error?: string }> {
        try {
            // Pipelines differ between pySigma stacks; list the target's own.
            await this.ensureStack(this.stackFor(target));
            if (!this.pythonModuleLoaded) {
                await this.loadPythonModule();
            }
            const targetInfo = this.targets.get(target);
            const backendName = targetInfo?.backend
                ? backendNameFromPackage(targetInfo.backend, target)
                : target;

            const pipelines = this.pyodide!.runPython(
                `get_available_pipelines(${JSON.stringify(backendName)})`,
                { globals: this.sigmaNamespace },
            );
            return { success: true, pipelines: pipelines?.toJs() ?? [] };
        } catch (error) {
            return {
                success: false,
                pipelines: [],
                error: error instanceof Error ? error.message : String(error),
            };
        }
    }
}
