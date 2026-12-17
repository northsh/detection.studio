import type { PySigmaStack, SigmaTarget } from "./types";

/** Key of the stack targets use unless they name another. */
export const DEFAULT_STACK = "default";

/**
 * pySigma stacks the default targets are pinned against. Each backend runs on
 * the newest stack its newest release supports:
 *
 * - `default` — pySigma 2.x. Needs google-re2 and PyYAML >= 6.0.4, which this
 *   package bundles as Pyodide wheels (see `src/wheels/README.md`).
 * - `v1`      — pySigma 1.x, for backends without a 2.x release yet.
 * - `legacy`  — pySigma 0.11, for backends that never released a 1.x build.
 *
 * Every pin here was verified end to end (install + convert a rule) in
 * Pyodide by `pysigma.integration.test.ts`.
 */
export const DEFAULT_PYSIGMA_STACKS: Readonly<Record<string, PySigmaStack>> = {
    default: {
        pysigma: "2.5.0",
        pipelines: ["pysigma-pipeline-windows==3.0.0", "pysigma-pipeline-sysmon==3.0.0"],
    },
    v1: {
        pysigma: "1.5.1",
        pipelines: ["pysigma-pipeline-windows==2.0.1", "pysigma-pipeline-sysmon==2.0.0"],
    },
    legacy: {
        pysigma: "0.11.23",
        pipelines: ["pysigma-pipeline-windows==1.2.0", "pysigma-pipeline-sysmon==1.0.4"],
    },
};

const ELASTICSEARCH = "pysigma-backend-elasticsearch==2.2.1";

/**
 * Framework-agnostic registry of conversion targets and their pySigma backend
 * packages. This intentionally carries no UI metadata (icons, colors, etc.) so
 * the package stays free of framework/asset dependencies.
 *
 * Backends are pinned exactly: micropip does not backtrack, so an unpinned
 * backend breaks as soon as upstream publishes a release for a newer pySigma.
 *
 * Consumers may pass their own registry via {@link PyodideSigmaOptions.targets}.
 */
export const DEFAULT_TARGETS: readonly SigmaTarget[] = [
    // ── pySigma 2.x (default stack) ──────────────────────────────────────
    {
        id: "splunk",
        title: "Splunk",
        backend: "pysigma-backend-splunk",
        requirement: "pysigma-backend-splunk==3.2.0",
    },
    { id: "esql", title: "ES|QL", backend: "pysigma-backend-elasticsearch", requirement: ELASTICSEARCH },
    { id: "lucene", title: "Lucene", backend: "pysigma-backend-elasticsearch", requirement: ELASTICSEARCH },
    { id: "eql", title: "EQL", backend: "pysigma-backend-elasticsearch", requirement: ELASTICSEARCH },
    {
        id: "opensearch",
        title: "OpenSearch",
        backend: "pysigma-backend-opensearch",
        plugin: "opensearch_lucene",
        // Depends on the Elasticsearch backend without an upper bound; pin both.
        requirement: ["pysigma-backend-opensearch==2.1.0", ELASTICSEARCH],
    },
    {
        id: "loki",
        title: "Loki",
        backend: "pysigma-backend-loki",
        requirement: "pysigma-backend-loki==0.17.0",
    },
    {
        id: "log_scale",
        title: "CrowdStrike Logscale",
        backend: "pysigma-backend-crowdstrike",
        requirement: "pysigma-backend-crowdstrike==4.0.0",
    },
    {
        id: "net_witness",
        title: "NetWitness",
        backend: "pysigma-backend-netwitness",
        requirement: "pysigma-backend-netwitness==0.3.0",
    },
    {
        id: "quickwit",
        title: "QuickWit",
        backend: "pysigma-backend-quickwit",
        requirement: "pysigma-backend-quickwit==0.2.0",
    },
    {
        id: "sentinel_one",
        title: "Sentinel One",
        backend: "pysigma-backend-sentinelone",
        requirement: "pysigma-backend-sentinelone==0.1.3",
    },
    {
        id: "sqlite",
        title: "SQLite",
        backend: "pysigma-backend-sqlite",
        requirement: "pysigma-backend-sqlite==2.3.0",
    },
    // ── pySigma 1.x: no 2.x release yet ──────────────────────────────────
    {
        id: "carbon_black",
        title: "Carbon Black",
        backend: "pysigma-backend-carbonblack",
        requirement: "pysigma-backend-carbonblack==0.1.14",
        stack: "v1",
    },
    {
        id: "kusto",
        title: "KQL (Kusto)",
        backend: "pysigma-backend-kusto",
        requirement: "pysigma-backend-kusto==1.0.1",
        stack: "v1",
    },
    {
        id: "panther",
        title: "Panther",
        backend: "pysigma-backend-panther",
        requirement: "pysigma-backend-panther==0.3.1",
        stack: "v1",
    },
    {
        id: "secops",
        title: "Google SecOps",
        backend: "pysigma-backend-secops",
        requirement: "pysigma-backend-secops==1.0.0",
        stack: "v1",
    },
    // ── pySigma 0.11: never released for 1.x ─────────────────────────────
    {
        id: "datadog",
        title: "DataDog",
        backend: "pysigma-backend-datadog",
        requirement: "pysigma-backend-datadog==0.3.1",
        stack: "legacy",
    },
    {
        id: "surreal_ql",
        title: "SurrealQL",
        backend: "pysigma-backend-surrealql",
        requirement: "pysigma-backend-surrealql==0.1.0",
        stack: "legacy",
    },
    {
        id: "uberagent",
        title: "uberAgent",
        backend: "pysigma-backend-uberagent",
        requirement: "pysigma-backend-uberagent==0.3.72",
        stack: "legacy",
    },
];

/**
 * Default target registry keyed by target id.
 */
export const DEFAULT_SIGMA_TARGETS: Map<string, SigmaTarget> = new Map(
    DEFAULT_TARGETS.map((t) => [t.id, t]),
);

/**
 * Build a target registry from a list of {@link SigmaTarget}s.
 */
export function createTargetRegistry(targets: readonly SigmaTarget[]): Map<string, SigmaTarget> {
    return new Map(targets.map((t) => [t.id, t]));
}

/**
 * Extract the bare backend name pySigma uses internally from a backend package
 * name, e.g. `pysigma-backend-splunk` -> `splunk`.
 */
export function backendNameFromPackage(backendPackage: string, fallback: string): string {
    const match = backendPackage.match(/pysigma-backend-(.+)/);
    return match ? match[1] : fallback;
}
