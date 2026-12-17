/**
 * Public types for @northsh/pysigma-node.
 */

/**
 * A Sigma conversion target (e.g. "splunk", "esql") and the PyPI backend
 * package required to convert to it.
 */
export interface SigmaTarget {
    /** Stable identifier passed to {@link SigmaConverter.convert}. */
    id: string;
    /** Human-readable title. */
    title: string;
    /** PyPI package name of the pySigma backend, e.g. `pysigma-backend-splunk`. */
    backend: string;
    /**
     * Name the backend registers as a pySigma plugin, when it differs from
     * {@link SigmaTarget.id} (e.g. OpenSearch registers `opensearch_lucene`).
     */
    plugin?: string;
    /**
     * Requirement(s) passed to micropip when installing the backend, e.g.
     * `pysigma-backend-splunk==2.1.0`. Defaults to {@link SigmaTarget.backend}.
     *
     * micropip does not backtrack, so a backend whose latest release needs a
     * different pySigma than its stack provides must be pinned here. Pass a
     * list to also pin a transitive backend (e.g. OpenSearch depends on the
     * Elasticsearch backend).
     */
    requirement?: string | string[];
    /**
     * Key of the {@link PySigmaStack} this backend runs on. Defaults to
     * `"default"`. Converting to a target on another stack makes the engine
     * swap the installed pySigma version first.
     */
    stack?: string;
}

/**
 * A pySigma release together with the pipeline packages built for it.
 * Backends are pinned against one of these.
 */
export interface PySigmaStack {
    /** Exact pySigma version, e.g. `"1.5.1"`. */
    pysigma: string;
    /** Pipeline package requirements installed alongside pySigma. */
    pipelines: string[];
}

/**
 * Parameters for a single rule conversion.
 */
export interface ConversionParams {
    /** The Sigma rule as a YAML string. */
    rule: string;
    /** Target backend id (must exist in the configured target registry). */
    target: string;
    /** Names of built-in pipelines to apply (resolved by pySigma plugins). */
    pipelines?: string[];
    /** Custom pipeline definitions as YAML strings. */
    pipelineYmls?: string[];
    /** Optional Sigma filter definition as a YAML string. */
    filterYml?: string;
    /** Backend output format (e.g. "default"). */
    format?: string;
    /** Optional correlation method supported by the backend. */
    correlationMethod?: string;
    /** Arbitrary backend-specific options. */
    backendOptions?: Record<string, unknown>;
}

/** An option a backend accepts, as reported by {@link BackendDescription}. */
export interface BackendOption {
    name: string;
    /** Value type, inferred from the default. */
    type: "boolean" | "number" | "string" | "string[]";
    /** The backend's default, or null when it has none. */
    default: boolean | number | string | string[] | null;
}

/** What a backend offers. */
export interface BackendDescription {
    /** Output format name → description. Always includes `default`. */
    formats: Record<string, string>;
    /** Correlation method name → description. Empty when unsupported. */
    correlationMethods: Record<string, string>;
    /** Options the backend reads from its constructor or `backend_options`. */
    options: BackendOption[];
}

/** Result of {@link SigmaConverter.exportPipeline}. */
export interface PipelineExportResult {
    success: boolean;
    /** The pipeline as editable YAML, with a comment header. */
    yaml?: string;
    /** Steps written in Python that have no YAML form and were left out. */
    skipped?: string[];
    error?: string;
}

/** Result of {@link SigmaConverter.describeBackend}. */
export interface BackendDescriptionResult {
    success: boolean;
    description?: BackendDescription;
    error?: string;
}

/** A field of the converted rule and the name(s) it has in the output. */
export interface FieldMapping {
    /** The field as written in the Sigma rule. */
    field: string;
    /** Its name(s) in the query, after pipelines mapped it. */
    outputs: string[];
}

/** What the engine and transports return for one conversion. */
export interface EngineConversionResult {
    result?: string;
    error?: string;
    success?: boolean;
    /** Fields of the converted rule, on success. */
    fields?: FieldMapping[];
}

/**
 * Result of a conversion. On success `query` holds the converted output;
 * on failure `error` is populated and `query` is empty.
 */
export interface SigmaConversionResult {
    query: string;
    error?: string;
    /** Fields of the converted rule and their names in the query. */
    fields?: FieldMapping[];
}

/**
 * Engine readiness / installation status, emitted to status listeners.
 */
export interface EngineStatus {
    /** True when the engine is fully initialised and idle. */
    ready: boolean;
    /** True once Pyodide and the base pySigma stack have loaded. */
    pyodideReady: boolean;
    /** Target ids whose backends have been installed. */
    installedBackends: string[];
    /** Key of the currently installed {@link PySigmaStack}, once loaded. */
    stack?: string;
    /** Currently installed pySigma version, once loaded. */
    pysigmaVersion?: string;
    /** Last error message, if any. */
    error?: string;
}

/** @deprecated Use {@link EngineStatus}. Kept for backwards compatibility. */
export type WorkerStatus = EngineStatus;

/**
 * Options controlling how Pyodide and pySigma are loaded.
 */
export interface PyodideSigmaOptions {
    /**
     * pySigma stacks targets can run on, keyed by {@link SigmaTarget.stack}.
     * Defaults to {@link DEFAULT_PYSIGMA_STACKS}; must contain `"default"`.
     */
    stacks?: Record<string, PySigmaStack>;
    /**
     * Override the pySigma version of the `"default"` stack.
     */
    pysigmaVersion?: string;
    /**
     * Override the pipeline packages of the `"default"` stack.
     */
    pipelinePackages?: string[];
    /**
     * Override the Pyodide `indexURL`. When omitted, a CDN URL is used in the
     * browser and the locally installed `pyodide` package is used in Node.
     */
    indexURL?: string;
    /**
     * Registry of conversion targets. Defaults to {@link DEFAULT_SIGMA_TARGETS}.
     */
    targets?: Map<string, SigmaTarget>;
    /**
     * Targets whose backends are installed during initialisation, in the same
     * dependency resolution as pySigma itself, so the first conversion to them
     * does not wait for a separate install. Typically the user's preferred
     * target. Only targets on the default pySigma stack are preloaded.
     */
    preloadTargets?: string[];
    /**
     * Optional callback invoked whenever the engine status changes.
     */
    onStatus?: (status: EngineStatus) => void;
}
