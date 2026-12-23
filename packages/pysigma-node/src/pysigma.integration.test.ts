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
import { describe, it, expect, beforeAll, afterAll } from "bun:test";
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

/** The same idea for targets that only read web traffic, such as a WAF. */
const WEB_RULE = `title: Whoami Execution
status: test
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains: whoami
    condition: selection
`;
const RULE_FOR: Record<string, string> = { cloudflare: WEB_RULE };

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

const WHEEL_CHECK = `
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
`;

describe("integration: bundled google-re2 and PyYAML wheels", () => {
  it(
    "provides a working RE2 engine and the libyaml-accelerated PyYAML",
    async () => {
      const pyodide = await loadPyodide();
      await pyodide.loadPackage("micropip");
      await installBundledWheels(pyodide);
      const result = pyodide.runPython(WHEEL_CHECK).toJs();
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
      const result = await engine.convert({ rule: RULE_FOR[id] ?? SIGMA_RULE, target: id });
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
      const results = await Promise.all(["splunk", "kusto", "datadog", "esql"].map((target) => engine.convert({ rule: SIGMA_RULE, target })));
      for (const r of results) {
        expect(r.error).toBeUndefined();
        expect(r.result).toMatch(/whoami/i);
      }
    },
    CONVERT_TIMEOUT * 2,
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
        pipelineYmls: [pipeline(["splunk"], "{query} | stats count by host"), pipeline(null, "{query} | LIMIT 10")],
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
    [5, "process.executable"],
    [100, "winlog.event_data.ExePath"],
  ])(
    "merges a custom pipeline at priority %i in priority order with the built-in ones",
    async (priority, field) => {
      const rule = SIGMA_RULE.replace(/detection:[\s\S]*$/, "detection:\n  sel:\n    ExePath|endswith: '\\\\evil.exe'\n  condition: sel\n");
      const premap = [
        "name: Pre-map",
        `priority: ${priority}`,
        "transformations:",
        "  - type: field_name_mapping",
        "    mapping:",
        "      ExePath: Image",
      ].join("\n");
      const result = await engine.convert({ rule, target: "esql", pipelines: ["ecs_windows"], pipelineYmls: [premap] });
      expect(result.error).toBeUndefined();
      expect(result.result).toContain(`\`${field}\``);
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
    ["cloudflare", "rule", /"expression": "lower\(http\.request\.uri\.query\) contains \\"whoami\\""/],
    ["cloudflare", "terraform", /resource "cloudflare_ruleset"/],
  ])(
    "converts to %s's %s format as text",
    async (target, format, expected) => {
      const result = await engine.convert({ rule: RULE_FOR[target] ?? SIGMA_RULE, target, format });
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

  // The backend escapes with backslashes, which Athena reads as text outside LIKE.
  it.each([
    ["an exact path", String.raw`Image: 'C:\Windows\a.exe'`, String.raw`LOWER(Image) = 'c:\windows\a.exe'`],
    ["a list", String.raw`Image: ['C:\a.exe', '50%']`, String.raw`LOWER(Image) IN ('c:\a.exe', '50%')`],
    ["a cased value", String.raw`Image|cased: 'C:\A'`, String.raw`Image = 'C:\A'`],
    ["a regex", String.raw`Image|re: "l'x \\d+"`, String.raw`REGEXP_LIKE(Image, 'l''x \d+')`],
    ["a regex flag", "Image|re|i: 'a'", "REGEXP_LIKE(Image, '(?i)a')"],
    ["a LIKE pattern", String.raw`Image|endswith: "\\it's_a"`, String.raw`LOWER(Image) LIKE '%\\it''s\_a' ESCAPE '\'`],
  ])(
    "writes %s as Athena reads it",
    async (_name, selection, expected) => {
      const rule = SIGMA_RULE.replace(/selection:\n[^]*?(?=\n\s*condition:)/, `selection:\n        ${selection}`);
      const result = await engine.convert({ rule, target: "athena" });
      expect(result.error).toBeUndefined();
      expect(result.result).toEndWith(` WHERE ${expected}`);
    },
    CONVERT_TIMEOUT,
  );

  // pySigma writes "not a or b or c" for these, which excludes the first dash only.
  it.each([
    ["splunk", 'Image="*\\\\w.exe" NOT (CommandLine IN ("* -q*", "* /q*",'],
    ["esql", 'not (to_lower(`CommandLine`) like "* -q*" or to_lower(`CommandLine`) like "* /q*" or'],
    ["log_scale", "not (CommandLine=/ -q/i or CommandLine=/ \\/q/i or"],
  ])(
    "excludes every windash value on %s",
    async (target, expected) => {
      const rule = SIGMA_RULE.replace("\\whoami.exe", "\\w.exe").replace(
        "condition: selection",
        "filter:\n        CommandLine|contains|windash: ' -q'\n    condition: selection and not filter",
      );
      const result = await engine.convert({ rule, target });
      expect(result.error).toBeUndefined();
      expect(result.result).toContain(expected);
    },
    CONVERT_TIMEOUT,
  );

  it.each([
    ["a wildcard inside a path", String.raw`Image: 'C:\\*\a.exe'`, String.raw`Image matches regex "(?is)^C:\\\\.*\\\\a\\.exe$"`],
    ["one in a list", String.raw`Image: ['x', 'a*b']`, String.raw`Image in~ ("x") or Image matches regex "(?is)^a.*b$"`],
    ["an empty field", "Image: null", "isempty(Image)"],
  ])(
    "writes %s as KQL reads it",
    async (_name, selection, expected) => {
      const rule = SIGMA_RULE.replace(/selection:\n[^]*?(?=\n\s*condition:)/, `selection:\n        ${selection}`);
      const result = await engine.convert({ rule, target: "kusto" });
      expect(result.error).toBeUndefined();
      expect(result.result).toBe(expected);
    },
    CONVERT_TIMEOUT,
  );

  // SentinelOne documents that a negated comparison without brackets returns no rows.
  it.each([
    [
      "a single negated condition",
      "Image|endswith: '\\x.exe'\n    filter:\n        User: 'bob'",
      "selection and not filter",
      String.raw`(tgt.process.image.path ends_with "\\x.exe" and (!(tgt.process.user in:anycase ("bob"))))`,
    ],
    ["a wildcard inside a path", "Image: 'C:\\\\*\\a.exe'", "selection", String.raw`tgt.process.image.path matches "(?s)^C:\\\\.*\\\\a\\.exe$"`],
    ["a regex", "CommandLine|re: 'a\"b'", "selection", String.raw`tgt.process.cmdline matches:matchcase "a\"b"`],
  ])(
    "writes %s as PowerQuery reads it",
    async (_name, selection, condition, expected) => {
      const rule = SIGMA_RULE.replace(/selection:\n[^]*?condition: \w+/, `selection:\n        ${selection}\n    condition: ${condition}`);
      const result = await engine.convert({ rule, target: "sentinel_one_pq" });
      expect(result.error).toBeUndefined();
      expect(result.result).toContain(expected);
    },
    CONVERT_TIMEOUT,
  );

  // The backend inverts filters, drops the anchors of listed values and leaves windash groups open.
  it.each([
    [
      "a filter with two fields",
      String.raw`selection:
        Image|endswith: '\a.exe'
    filter:
        Image|startswith: 'C:\Win\'
        CommandLine|contains: 'ok'
    condition: selection and not filter`,
      String.raw`target.process.file.full_path = /\\a\.exe$/ nocase AND (target.process.file.full_path != /^C:\\Win\\/ nocase OR target.process.command_line != /ok/ nocase)`,
    ],
    [
      "listed values",
      String.raw`selection:
        Image|endswith: ['\a.exe', '/b']
    condition: selection`,
      String.raw`target.process.file.full_path = /\\a\.exe$|\/b$/ nocase`,
    ],
    [
      "a wildcard inside a path",
      String.raw`selection:
        Image: 'C:\\*\a.exe'
    condition: selection`,
      String.raw`target.process.file.full_path = /^C:\\.*\\a\.exe$/ nocase`,
    ],
    [
      "windash",
      String.raw`selection:
        Image: 'C:\w.exe'
        CommandLine|contains|windash: ' -q'
    condition: selection`,
      String.raw`target.process.file.full_path = "C:\\w.exe" nocase AND target.process.command_line = / -q| \/q| –q| —q| ―q/ nocase`,
    ],
  ])(
    "writes %s for SecOps with its Sigma meaning",
    async (_name, detection, expected) => {
      const rule = `title: T\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    ${detection}`;
      const result = await engine.convert({ rule, target: "secops", pipelines: ["secops_udm"] });
      expect(result.error).toBeUndefined();
      expect(result.result).toBe(`(metadata.event_type = "PROCESS_LAUNCH") AND (${expected})`);
    },
    CONVERT_TIMEOUT,
  );

  it(
    "writes YARA-L that Google SecOps accepts",
    async () => {
      const rule = SIGMA_RULE.replace(/title: .*/, "title: 7-Zip.exe - odd");
      const result = await engine.convert({ rule, target: "secops", pipelines: ["secops_udm"], format: "yara_l" });
      expect(result.error).toBeUndefined();
      expect(result.result).toStartWith("rule rule_7_zip_exe_odd {\n  meta:\n");
      expect(result.result).toEndWith("\n\n  condition:\n    $event1\n}");
      expect(result.result).not.toContain('"None"');
    },
    CONVERT_TIMEOUT,
  );

  it.each([
    ["splunk", ["default", "savedsearches", "data_model"], "min_time"],
    ["loki", ["default", "ruler", "grafana_alerting"], "add_line_filters"],
    ["athena", ["default"], "table"],
    ["kusto", ["default"], null],
    ["openobserve", ["default"], null],
    ["cloudflare", ["default", "rule", "terraform"], "rule_action"],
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
