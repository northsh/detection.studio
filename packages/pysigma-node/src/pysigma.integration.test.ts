/**
 * End-to-end integration tests.
 *
 * Unlike the unit tests (which mock the transport), these boot a *real* Pyodide
 * instance, install pySigma plus a backend from PyPI over the network, and run
 * an actual Sigma rule conversion. They are therefore slow and require network
 * access. They run alongside the unit tests with `bun run test`.
 *
 * In Node, the engine loads the locally installed `pyodide` package; micropip
 * comes from the Pyodide CDN, jq / google-re2 / PyYAML from the wheels bundled
 * in this package, and pySigma plus the backends from PyPI.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { PyodideSigmaEngine } from "./core";
import { SigmaConverter } from "./SigmaConverter";
import type { EngineStatus } from "./types";
import { loadPyodide } from "pyodide";
import { installBundledWheels, installJq } from "./native-packages";
import { DEFAULT_PYSIGMA_STACKS, DEFAULT_TARGETS } from "./targets";

/** A minimal, valid Sigma rule that every backend should be able to convert. */
const SIGMA_RULE = `title: Whoami Execution
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: \\whoami.exe
    condition: selection
`;

/** Targets for web traffic only (no process_creation fields) convert a web rule. */
const WEB_RULE = `title: Whoami in a Query String
status: test
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains: whoami
    condition: selection
`;
const WEB_TARGETS = new Set(["cloudflare"]);

// Booting Pyodide + installing wheels over the network is slow; give each hook
// and test plenty of headroom.
const BOOT_TIMEOUT = 180_000;
const CONVERT_TIMEOUT = 120_000;

describe("integration: bundled jq wheel", () => {
    it(
        "runs jq projections and native Oniguruma regular expressions",
        async () => {
            const pyodide = await loadPyodide();
            await pyodide.loadPackage("micropip");
            await installJq(pyodide);
            expect(
                pyodide.runPython(`
import jq
from importlib.metadata import version
assert version("jq") == "1.13.0"
assert jq.all(".items[] | .name", {"items": [{"name": "whoami.exe"}]}) == ["whoami.exe"]
jq.first('test("whoami[.]exe$")', "whoami.exe")
        `),
            ).toBe(true);
        },
        BOOT_TIMEOUT,
    );
});

describe("integration: bundled google-re2 and PyYAML wheels", () => {
    it(
        "provides a working RE2 engine and the libyaml-accelerated PyYAML",
        async () => {
            const pyodide = await loadPyodide();
            await pyodide.loadPackage("micropip");
            await installBundledWheels(pyodide);
            const result = pyodide
                .runPython(`
import re2, yaml
out = [
    yaml.__version__,
    yaml.__with_libyaml__,
    yaml.load("a: [1, 2]", Loader=yaml.CSafeLoader) == {"a": [1, 2]},
    bool(re2.search(r"(?i)\\\\cmd\\.exe$", "C:\\\\Windows\\\\CMD.EXE")),
    re2.sub(r"\\d+", "#", "a1b22"),
]
try:
    re2.compile(r"(a)\\1")  # RE2 has no backreferences
    out.append("accepted")
except re2.error:
    out.append("rejected")
out
`)
                .toJs();
            expect(result).toEqual(["6.0.5", true, true, true, "a#b#", "rejected"]);
        },
        BOOT_TIMEOUT,
    );
});

/**
 * The backend → pySigma map in targets.ts is only trustworthy if every pin
 * actually installs and converts. Targets are ordered so the engine switches
 * stacks in both directions (2.x → 1.x → 0.11 → 2.x).
 */
describe("integration: every default target converts on its pinned stack", () => {
    let engine: PyodideSigmaEngine;
    const order = [
        ...DEFAULT_TARGETS.filter((t) => !t.stack),
        ...DEFAULT_TARGETS.filter((t) => t.stack === "v1"),
        ...DEFAULT_TARGETS.filter((t) => t.stack === "legacy"),
    ];

    beforeAll(async () => {
        engine = new PyodideSigmaEngine();
        await engine.init();
    }, BOOT_TIMEOUT);

    it.each(order.map((t) => [t.id, t.stack ?? "default"]))(
        "%s (%s stack)",
        async (id, stack) => {
            const rule = WEB_TARGETS.has(id) ? WEB_RULE : SIGMA_RULE;
            const result = await engine.convert({ rule, target: id });
            expect(result.error).toBeUndefined();
            expect(result.result).toMatch(/whoami/i);
            expect(engine.getStatus()).toMatchObject({
                stack,
                pysigmaVersion: DEFAULT_PYSIGMA_STACKS[stack].pysigma,
            });
        },
        CONVERT_TIMEOUT,
    );

    it(
        "switches back to the default stack and still converts",
        async () => {
            const result = await engine.convert({ rule: SIGMA_RULE, target: "splunk" });
            expect(result.error).toBeUndefined();
            expect(engine.getStatus().pysigmaVersion).toBe(DEFAULT_PYSIGMA_STACKS.default.pysigma);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "keeps concurrent requests for targets on different stacks consistent",
        async () => {
            const results = await Promise.all(
                ["splunk", "kusto", "datadog", "esql"].map((target) =>
                    engine.convert({ rule: SIGMA_RULE, target }),
                ),
            );
            for (const r of results) {
                expect(r.error).toBeUndefined();
                expect(r.result).toMatch(/whoami/i);
            }
        },
        CONVERT_TIMEOUT * 2,
    );
});

describe("integration: bundled Cloudflare backend", () => {
    it(
        "installs from the bundled wheel and converts typed fields, headers and the rule format",
        async () => {
            const engine = new PyodideSigmaEngine({ preloadTargets: ["cloudflare"] });
            await engine.init();
            const rule = `title: Scanner
status: test
logsource:
    category: webserver
detection:
    selection:
        c-useragent|contains: sqlmap
        cs(X-Forwarded-For): 192.0.2.1
        sc-status: [403, '404']
    condition: selection
`;
            const plain = await engine.convert({ rule, target: "cloudflare" });
            expect(plain.error).toBeUndefined();
            expect(plain.result).toBe(
                'lower(http.user_agent) contains "sqlmap" and ' +
                    'any(lower(http.request.headers["x-forwarded-for"][*])[*] eq "192.0.2.1") and ' +
                    "http.response.code in {403 404}",
            );
            const json = await engine.convert({ rule, target: "cloudflare", format: "rule" });
            expect(json.error).toBeUndefined();
            expect(JSON.parse(String(json.result))).toMatchObject({
                action: "log",
                description: "Scanner",
            });
        },
        BOOT_TIMEOUT,
    );
});

describe("integration: preloading backends", () => {
    it(
        "installs preloaded backends during init and converts without another install",
        async () => {
            const engine = new PyodideSigmaEngine({ preloadTargets: ["loki", "datadog"] });
            // Requested after construction but before boot reaches its install step.
            engine.preload(["esql"]);
            await engine.init();
            const status = engine.getStatus();
            // datadog is on another stack, so it is not preloaded.
            expect([...status.installedBackends].sort()).toEqual(["esql", "loki"]);

            const result = await engine.convert({ rule: SIGMA_RULE, target: "loki" });
            expect(result.error).toBeUndefined();
            expect(result.result).toMatch(/whoami/i);

            // A preload after boot installs in the background.
            engine.preload(["splunk"]);
            await engine.getAvailablePipelines("splunk"); // queued behind the install
            expect(engine.getStatus().installedBackends).toContain("splunk");
        },
        BOOT_TIMEOUT,
    );
});

describe("integration: PyodideSigmaEngine", () => {
    let engine: PyodideSigmaEngine;
    const statuses: EngineStatus[] = [];

    beforeAll(async () => {
        engine = new PyodideSigmaEngine({
            onStatus: (s) => statuses.push(s),
        });
        await engine.init();
    }, BOOT_TIMEOUT);

    it("becomes ready after init and reports pyodide loaded", () => {
        expect(engine.isReady()).toBe(true);
        const status = engine.getStatus();
        expect(status.ready).toBe(true);
        expect(status.pyodideReady).toBe(true);
        expect(status.error).toBeUndefined();
    });

    it("emitted a pyodideReady status before becoming fully ready", () => {
        expect(statuses.some((s) => s.pyodideReady)).toBe(true);
        expect(statuses.some((s) => s.ready)).toBe(true);
    });

    it(
        "installs the splunk backend on demand and converts a Sigma rule",
        async () => {
            const install = await engine.installBackend("splunk");
            expect(install.success).toBe(true);
            expect(engine.getStatus().installedBackends).toContain("splunk");

            const result = await engine.convert({
                rule: SIGMA_RULE,
                target: "splunk",
            });

            expect(result.success).toBe(true);
            expect(result.error).toBeUndefined();
            // The Splunk backend lowercases the field and emits an SPL search.
            expect(result.result).toBeTypeOf("string");
            expect(result.result).toContain("whoami.exe");
            expect(result.result).toContain("Image=");
        },
        CONVERT_TIMEOUT,
    );

    it(
        "lists available pipelines for an installed backend",
        async () => {
            await engine.installBackend("splunk");
            const { success, pipelines } = await engine.getAvailablePipelines("splunk");
            expect(success).toBe(true);
            expect(Array.isArray(pipelines)).toBe(true);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "returns a structured error for an unknown backend target",
        async () => {
            const result = await engine.convert({
                rule: SIGMA_RULE,
                target: "does-not-exist",
            });
            expect(result.success).toBe(false);
            expect(result.error).toBeTruthy();
        },
        CONVERT_TIMEOUT,
    );
});

describe("integration: SigmaConverter (high-level facade)", () => {
    let converter: SigmaConverter;

    beforeAll(() => {
        // DirectTransport (no worker) runs the engine in-process and kicks off
        // initialisation eagerly.
        converter = new SigmaConverter();
    });

    afterAll(() => {
        converter.dispose();
    });

    it(
        "becomes ready, then converts a rule to a non-empty Splunk query",
        async () => {
            await converter.installBackend("splunk");
            expect(converter.isReady()).toBe(true);

            const { query, error } = await converter.convert(SIGMA_RULE, "splunk");

            expect(error).toBeUndefined();
            expect(query).toContain("whoami.exe");
        },
        BOOT_TIMEOUT,
    );

    it(
        "converts the same rule to a second backend (elasticsearch / esql)",
        async () => {
            const { query, error } = await converter.convert(SIGMA_RULE, "esql");

            expect(error).toBeUndefined();
            expect(query).toContain("whoami.exe");
        },
        CONVERT_TIMEOUT,
    );

    it(
        "surfaces an error for a target not in the registry",
        async () => {
            const restricted = new SigmaConverter({
                targets: new Map([
                    [
                        "splunk",
                        {
                            id: "splunk",
                            title: "Splunk",
                            backend: "pysigma-backend-splunk",
                        },
                    ],
                ]),
            });

            const { query, error } = await restricted.convert(SIGMA_RULE, "loki");
            expect(query).toBe("");
            expect(error).toBe("Unsupported target: loki");

            restricted.dispose();
        },
        BOOT_TIMEOUT,
    );
});

describe("integration: custom pipelines", () => {
    let engine: PyodideSigmaEngine;

    const pipeline = (allowed: string[] | null, template: string) =>
        [
            "name: Test pipeline",
            "priority: 100",
            ...(allowed ? ["allowed_backends:", ...allowed.map((b) => `  - ${b}`)] : []),
            "postprocessing:",
            "  - type: simple_template",
            `    template: "${template}"`,
        ].join("\n");

    beforeAll(async () => {
        engine = new PyodideSigmaEngine();
        await engine.init();
    }, BOOT_TIMEOUT);

    it(
        "applies a pipeline whose allowed_backends lists the target",
        async () => {
            const result = await engine.convert({
                rule: SIGMA_RULE,
                target: "splunk",
                pipelineYmls: [pipeline(["splunk"], "index=windows {query} | stats count by host")],
            });
            expect(result.error).toBeUndefined();
            expect(result.result).toMatch(/^index=windows .*whoami.* \| stats count by host$/);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "skips a pipeline whose allowed_backends excludes the target",
        async () => {
            const result = await engine.convert({
                rule: SIGMA_RULE,
                target: "esql",
                pipelineYmls: [
                    pipeline(["splunk"], "{query} | stats count by host"),
                    pipeline(null, "{query} | LIMIT 10"),
                ],
            });
            expect(result.error).toBeUndefined();
            expect(result.result).not.toContain("stats count");
            expect(result.result).toMatch(/whoami.*\| LIMIT 10$/);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "matches allowed_backends against the target id as well as the plugin name",
        async () => {
            for (const allowed of ["opensearch", "opensearch_lucene"]) {
                const result = await engine.convert({
                    rule: SIGMA_RULE,
                    target: "opensearch",
                    pipelineYmls: [pipeline([allowed], "PREFIX {query}")],
                });
                expect(result.error).toBeUndefined();
                expect(result.result).toMatch(/^PREFIX .*whoami/);
            }
        },
        CONVERT_TIMEOUT,
    );

    it.each([
        ["kusto", "v1"],
        ["openobserve", "legacy"],
    ])(
        "parses allowed_backends and runs postprocessing on %s (%s stack)",
        async (target) => {
            const result = await engine.convert({
                rule: SIGMA_RULE,
                target,
                pipelineYmls: [pipeline([target], "PREFIX {query}"), pipeline(["splunk"], "{query} SPLUNK ONLY")],
            });
            expect(result.error).toBeUndefined();
            expect(result.result).toMatch(/^PREFIX .*whoami/);
            expect(result.result).not.toContain("SPLUNK ONLY");
        },
        CONVERT_TIMEOUT,
    );
});

describe("integration: output formats and backend description", () => {
    let engine: PyodideSigmaEngine;

    beforeAll(async () => {
        engine = new PyodideSigmaEngine();
        await engine.init();
    }, BOOT_TIMEOUT);

    it.each([
        ["splunk", "savedsearches", /\[Whoami Execution\]\n.*search = /s],
        ["lucene", "dsl_lucene", /^\{\n {2}"query": \{/],
        ["esql", "kibana_ndjson", /^\{"attributes": .*\}$/],
        ["esql", "siem_rule", /"query": "from \*/],
        ["loki", "ruler", /^groups:\n/],
        ["clickhouse", "clickdetect", /^id: /m],
        ["sqlite", "zircolite", /^\[\{"title": "Whoami Execution"/],
    ])(
        "converts to %s's %s format as text",
        async (target, format, expected) => {
            const result = await engine.convert({ rule: SIGMA_RULE, target, format });
            expect(result.error).toBeUndefined();
            expect(typeof result.result).toBe("string");
            expect(result.result).toMatch(expected);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "rejects a format the backend does not have",
        async () => {
            const result = await engine.convert({ rule: SIGMA_RULE, target: "splunk", format: "nope" });
            expect(result.error).toMatch(/Output format 'nope' is not supported/);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "applies backend options",
        async () => {
            const result = await engine.convert({
                rule: SIGMA_RULE,
                target: "athena",
                backendOptions: { table: "security_lake.process" },
            });
            expect(result.error).toBeUndefined();
            expect(result.result).toMatch(/FROM security_lake\.process WHERE/);
        },
        CONVERT_TIMEOUT,
    );

    it.each([
        ["splunk", ["default", "savedsearches", "data_model"], "min_time"],
        ["loki", ["default", "ruler", "grafana_alerting"], "add_line_filters"],
        ["athena", ["default"], "table"],
        ["kusto", ["default"], null],
        ["openobserve", ["default"], null],
    ])(
        "describes %s",
        async (target, formats, option) => {
            const result = await engine.describeBackend(target);
            expect(result.error).toBeUndefined();
            expect(Object.keys(result.description!.formats)).toEqual(expect.arrayContaining(formats));
            if (option) expect(result.description!.options.map((o) => o.name)).toContain(option);
        },
        CONVERT_TIMEOUT,
    );
});

describe("integration: ejecting built-in pipelines", () => {
    let engine: PyodideSigmaEngine;

    beforeAll(async () => {
        engine = new PyodideSigmaEngine();
        await engine.init();
    }, BOOT_TIMEOUT);

    // One per stack: the ejected YAML must convert exactly like the built-in.
    it.each([
        ["splunk", "splunk_windows"],
        ["esql", "ecs_windows"],
        ["splunk", "sysmon"],
        ["kusto", "microsoft_xdr"],
        ["datadog", "sysmon"],
    ])(
        "%s: %s converts the same once ejected",
        async (target, pipeline) => {
            const exported = await engine.exportPipeline(target, pipeline);
            expect(exported.error).toBeUndefined();
            expect(exported.yaml).toMatch(/^# Ejected from the built-in/);
            expect(exported.yaml).toMatch(/\ntransformations:\n/);

            const builtIn = await engine.convert({ rule: SIGMA_RULE, target, pipelines: [pipeline] });
            const ejected = await engine.convert({ rule: SIGMA_RULE, target, pipelineYmls: [exported.yaml!] });
            expect(ejected.error).toBeUndefined();
            if (exported.skipped!.length === 0) {
                expect(ejected.result).toEqual(builtIn.result);
            }
        },
        CONVERT_TIMEOUT,
    );

    it(
        "lists Python-only steps it had to leave out",
        async () => {
            const exported = await engine.exportPipeline("kusto", "microsoft_xdr");
            expect(exported.skipped!.join("\n")).toMatch(/Python-only transformation SetQueryTableStateTransformation/);
            expect(exported.yaml).toMatch(/# Some steps are written in Python/);
        },
        CONVERT_TIMEOUT,
    );

    it(
        "reports an unknown pipeline",
        async () => {
            const exported = await engine.exportPipeline("splunk", "no_such_pipeline");
            expect(exported.success).toBe(false);
            expect(exported.error).toMatch(/no_such_pipeline/);
        },
        CONVERT_TIMEOUT,
    );
});

describe("integration: field mappings of a conversion", () => {
    let engine: PyodideSigmaEngine;

    beforeAll(async () => {
        engine = new PyodideSigmaEngine();
        await engine.init();
    }, BOOT_TIMEOUT);

    it(
        "reports how pipelines renamed the rule's fields",
        async () => {
            const result = await engine.convert({ rule: SIGMA_RULE, target: "esql", pipelines: ["ecs_windows"] });
            expect(result.error).toBeUndefined();
            expect(result.fields).toContainEqual({ field: "Image", outputs: ["process.executable"] });
        },
        CONVERT_TIMEOUT,
    );

    // One target per pySigma stack; Datadog's own pipeline prefixes fields
    it.each([
        ["splunk", "Image"],
        ["kusto", "Image"],
        ["datadog", "@Image"],
    ])(
        "%s: Image is %s in the output",
        async (target, output) => {
            const result = await engine.convert({ rule: SIGMA_RULE, target });
            expect(result.error).toBeUndefined();
            expect(result.fields).toContainEqual({ field: "Image", outputs: [output] });
        },
        CONVERT_TIMEOUT,
    );
});
