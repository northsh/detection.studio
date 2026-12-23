import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { DEFAULT_SIGMA_TARGETS } from "@northsh/pysigma-node/targets";
import { initSync, evaluate } from "@/lib/rsigma-wasm/pkg/rsigma_wasm";
import { PIPELINE_EXAMPLES, examplesFor, renderPipelineExample, ruleContext, type PipelineExample } from "@/templates/pipelines/catalog";
import { snakeCase } from "@/templates/pipelines/fieldMaps";
import { pipelineAppliesTo } from "@/lib/pipelineScope";
import { planRename, parseRule } from "@/lib/renamePipeline";
import { RSIGMA_TRANSFORMATION_KEYS } from "@/lib/sigma/validatePipeline";

const PROCESS_RULE = `title: Encoded PowerShell
id: 5f3c1c2a-1111-4222-8333-944455556666
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains|all:
      - ' -enc '
      - ' -nop '
  filter:
    - ParentImage: 'C:\\Windows\\explorer.exe'
    - OriginalFileName: 'pwsh.dll'
  keywords:
    - 'ignored keyword'
  condition: selection and not filter
`;

const NETWORK_RULE = `title: Outbound RDP
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    DestinationPort: 3389
    Image|endswith: '\\mstsc.exe'
  condition: selection
`;

const PROCESS_EVENT = {
  EventID: 1,
  Computer: "WS-1",
  Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  CommandLine: "powershell -nop -enc SQBFAFgA",
  ParentImage: "C:\\Windows\\System32\\cmd.exe",
};

const NETWORK_EVENT = {
  EventID: 3,
  Computer: "WS-1",
  Image: "C:\\Windows\\System32\\mstsc.exe",
  DestinationPort: 3389,
};

// Every type rsigma-eval's pipeline parser accepts; anything else makes the
// whole sample evaluation fail with "unknown transformation type".
const RSIGMA_TYPES = new Set(Object.keys(RSIGMA_TRANSFORMATION_KEYS));

// Examples that rename fields: Sysmon-shaped sample data no longer matches.
const RENAMES_FIELDS = new Set([
  "rename-fields",
  "prefix-fields",
  "splunk-cim",
  "elastic-ecs",
  "lucene-keyword",
  "kusto-defender",
  "kusto-custom-log",
  "kusto-hunting",
  "kusto-custom-detection",
  "kusto-device-info",
  "kusto-sentinel-security-event",
  "kusto-summarize",
  "kusto-bin",
  "kusto-stacking",
]);

/** Every (example, SIEM) pair the menu can produce. */
const CASES: [string, string, PipelineExample][] = PIPELINE_EXAMPLES.flatMap((e) =>
  (e.siems ?? ["splunk", "kusto"]).map((siem) => [e.id, siem, e] as [string, string, PipelineExample]),
);

function evaluatePipeline(rule: string, event: object, pipeline: string) {
  return JSON.parse(evaluate(rule, JSON.stringify([event]), JSON.stringify([pipeline]), "[]")) as {
    stats: { total_matches: number };
    error: string | null;
  };
}

describe("ruleContext", () => {
  it("collects detection fields without modifiers, across lists of maps, skipping keywords", () => {
    expect(ruleContext(PROCESS_RULE)).toEqual({
      title: "Encoded PowerShell",
      logsource: { product: "windows", category: "process_creation" },
      fields: ["Image", "CommandLine", "ParentImage", "OriginalFileName"],
      standalone: ["ParentImage", "OriginalFileName"],
    });
  });

  it("falls back to a process creation context for missing or broken rules", () => {
    for (const content of [undefined, "", "title: [unclosed", "just a string"]) {
      expect(ruleContext(content)).toMatchObject({
        logsource: { category: "process_creation", product: "windows" },
        fields: ["Image", "CommandLine"],
      });
    }
  });
});

describe("snakeCase", () => {
  it.each([
    ["CommandLine", "command_line"],
    ["DestinationIp", "destination_ip"],
    ["OriginalFileName", "original_file_name"],
    ["EventID", "event_id"],
    ["already_snake", "already_snake"],
  ])("%s → %s", (input, output) => expect(snakeCase(input)).toBe(output));
});

describe("pipeline examples catalogue", () => {
  it("has unique ids", () => {
    const ids = PIPELINE_EXAMPLES.map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("only targets SIEMs the converter knows", () => {
    for (const e of PIPELINE_EXAMPLES) {
      for (const siem of e.siems ?? []) expect(DEFAULT_SIGMA_TARGETS.has(siem), `${e.id}: ${siem}`).toBe(true);
    }
  });

  it("offers a SIEM its own examples first and the generic ones for every SIEM", () => {
    const splunk = examplesFor("splunk");
    expect(splunk.specific.map((e) => e.id)).toContain("splunk-stats");
    expect(splunk.specific.every((e) => e.siems?.includes("splunk"))).toBe(true);
    expect(splunk.generic.length).toBeGreaterThan(0);
    expect(splunk.generic.every((e) => !e.siems)).toBe(true);

    expect(examplesFor("panther").specific).toEqual([]);
    expect(examplesFor("panther").generic).toEqual(splunk.generic);
    expect(examplesFor(undefined).specific).toEqual([]);
  });

  it("hides examples the legacy pySigma stack cannot run from its SIEMs", () => {
    const legacy = examplesFor("datadog").generic.map((e) => e.id);
    expect(legacy).not.toContain("lowercase-values");
    expect(legacy).toContain("rename-fields");
    expect(examplesFor("kusto").generic.map((e) => e.id)).toContain("lowercase-values");
  });

  it("offers Cloudflare no example that needs host log fields", () => {
    const ids = examplesFor("cloudflare").generic.map((e) => e.id);
    expect(ids).not.toContain("sysmon-logsource");
    expect(ids).toContain("placeholders");
  });

  it("drops a field the rule uses unless it is a selection on its own", () => {
    const example = PIPELINE_EXAMPLES.find((e) => e.id === "unsupported-fields")!;
    const dropped = (rule: string) => (yaml.load(renderPipelineExample(example, rule, "splunk")) as any).transformations[0].field_name_conditions[0].fields[0];
    const rule = (detection: string) =>
      `title: t\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n${detection}  condition: selection\n`;

    expect(dropped(rule("  selection:\n    Image: a\n    Company: b\n"))).toBe("Company");
    // Company alone would leave an empty selection, which rsigma rejects.
    expect(dropped(rule("  selection:\n    Image: a\n  other:\n    Company: b\n"))).toBe("OriginalFileName");
  });
});

describe.each(CASES)("example %s for %s", (_id, siem, example) => {
  let out: string;
  let doc: any;

  beforeAll(() => {
    out = renderPipelineExample(example, PROCESS_RULE, siem);
    doc = yaml.load(out);
  });

  it("renders a commented, valid pipeline document", () => {
    expect(out.startsWith(`# ${example.title}: `)).toBe(true);
    expect(out).toContain('Generated for "Encoded PowerShell"');
    expect(doc.name).toBeTypeOf("string");
    expect(doc.priority).toBeTypeOf("number");
    expect((doc.transformations?.length ?? 0) + (doc.postprocessing?.length ?? 0)).toBeGreaterThan(0);
  });

  it("is limited to its SIEMs through allowed_backends", () => {
    if (example.siems) {
      expect(doc.allowed_backends).toEqual([...example.siems]);
      expect(pipelineAppliesTo(out, siem)).toBe(true);
      expect(pipelineAppliesTo(out, "does_not_exist")).toBe(false);
    } else {
      expect(doc.allowed_backends).toBeUndefined();
      expect(pipelineAppliesTo(out, "does_not_exist")).toBe(true);
    }
  });

  it("only uses transformation types rsigma understands", () => {
    for (const t of doc.transformations ?? []) expect(RSIGMA_TYPES.has(t.type), t.type).toBe(true);
  });

  it("scopes its items to the rule's log source", () => {
    const items = [...(doc.transformations ?? []), ...(doc.postprocessing ?? [])];
    const scoped = items.filter((i: any) => i.rule_conditions);
    for (const item of scoped) {
      expect(item.rule_conditions[0]).toMatchObject({ type: "logsource", product: "windows" });
    }
  });

  it("keeps simple templates referring to the query", () => {
    for (const p of doc.postprocessing ?? []) {
      if (p.type === "simple_template") expect(p.template).toContain("{query}");
    }
  });
});

describe("pipeline examples under rsigma evaluation", () => {
  beforeAll(() => {
    const wasmUrl = new URL("../../lib/rsigma-wasm/pkg/rsigma_wasm_bg.wasm", import.meta.url);
    initSync({ module: readFileSync(fileURLToPath(wasmUrl)) });
  });

  it("matches the sample events without any pipeline", () => {
    expect(evaluatePipeline(PROCESS_RULE, PROCESS_EVENT, "").stats.total_matches).toBe(1);
    expect(evaluatePipeline(NETWORK_RULE, NETWORK_EVENT, "").stats.total_matches).toBe(1);
  });

  it.each(CASES)("%s for %s parses and evaluates", (id, siem, example) => {
    for (const [rule, event] of [
      [PROCESS_RULE, PROCESS_EVENT],
      [NETWORK_RULE, NETWORK_EVENT],
    ] as const) {
      const result = evaluatePipeline(rule, event, renderPipelineExample(example, rule, siem));
      expect(result.error).toBeNull();
      // Field renames point the rule at another schema; everything else must
      // leave a matching Sysmon event matching.
      expect(result.stats.total_matches).toBe(RENAMES_FIELDS.has(id) ? 0 : 1);
    }
  });

  it("evaluates renamed fields against data in the target schema", () => {
    const ecs = PIPELINE_EXAMPLES.find((e) => e.id === "elastic-ecs")!;
    const event = {
      process: {
        executable: PROCESS_EVENT.Image,
        command_line: PROCESS_EVENT.CommandLine,
        parent: { executable: PROCESS_EVENT.ParentImage },
      },
    };
    const result = evaluatePipeline(PROCESS_RULE, event, renderPipelineExample(ecs, PROCESS_RULE, "esql"));
    expect(result.error).toBeNull();
    expect(result.stats.total_matches).toBe(1);
  });

  it("excludes listed hosts", () => {
    const exclude = PIPELINE_EXAMPLES.find((e) => e.id === "exclude-hosts")!;
    const pipeline = renderPipelineExample(exclude, PROCESS_RULE, "splunk");
    const onBuildServer = { ...PROCESS_EVENT, Computer: "BUILD-01" };
    expect(evaluatePipeline(PROCESS_RULE, onBuildServer, pipeline).stats.total_matches).toBe(0);
  });

  it("matches the rule's paths on any drive", () => {
    const anyDrive = PIPELINE_EXAMPLES.find((e) => e.id === "any-drive")!;
    const rule = PROCESS_RULE.replace("'\\powershell.exe'", "'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'").replace(
      "Image|endswith",
      "Image",
    );
    const onD = { ...PROCESS_EVENT, Image: PROCESS_EVENT.Image.replace("C:", "D:") };
    expect(evaluatePipeline(rule, onD, "").stats.total_matches).toBe(0);
    expect(evaluatePipeline(rule, onD, renderPipelineExample(anyDrive, rule, "splunk")).stats.total_matches).toBe(1);
  });

  // The quick rename scopes itself to the rule's logsource: rsigma must accept
  // the step and leave rules from other log sources alone.
  it.each([
    ["process rule, renamed", PROCESS_RULE, PROCESS_RULE, 0],
    ["network rule, other logsource", PROCESS_RULE, NETWORK_RULE, 1],
    ["network rule, renamed", NETWORK_RULE, NETWORK_RULE, 0],
    ["process rule, other logsource", NETWORK_RULE, PROCESS_RULE, 1],
  ])("a quick rename of Image applies by logsource: %s", (_name, renamedIn, evaluated, matches) => {
    const plan = planRename([], "Image", "Image", "exe", { rule: parseRule(renamedIn) });
    if (plan.kind !== "create") throw new Error(plan.kind);
    const event = evaluated === PROCESS_RULE ? PROCESS_EVENT : NETWORK_EVENT;
    const result = evaluatePipeline(evaluated, event, plan.content);
    expect(result.error).toBeNull();
    expect(result.stats.total_matches).toBe(matches);
  });

  it("requires the Sysmon EventID once the log source is mapped to Sysmon", () => {
    const sysmon = PIPELINE_EXAMPLES.find((e) => e.id === "sysmon-logsource")!;
    const pipeline = renderPipelineExample(sysmon, NETWORK_RULE, "splunk");
    expect(evaluatePipeline(NETWORK_RULE, NETWORK_EVENT, pipeline).stats.total_matches).toBe(1);
    expect(evaluatePipeline(NETWORK_RULE, { ...NETWORK_EVENT, EventID: 1 }, pipeline).stats.total_matches).toBe(0);
  });
});

describe("pipeline example icons", () => {
  it("has an icon for every example", async () => {
    const { PIPELINE_EXAMPLE_ICONS } = await import("@/templates/pipelines/icons");
    for (const e of PIPELINE_EXAMPLES) expect(PIPELINE_EXAMPLE_ICONS[e.id], e.id).toBeDefined();
    expect(Object.keys(PIPELINE_EXAMPLE_ICONS).sort()).toEqual(PIPELINE_EXAMPLES.map((e) => e.id).sort());
  });
});

describe("examples follow the rule's log source", () => {
  const ruleWith = (logsource: string) =>
    `title: R\nlogsource:\n${logsource.replace(/^/gm, "  ")}\ndetection:\n  selection:\n    CommandLine|contains: x\n  condition: selection\n`;
  const build = (id: string, siem: string, logsource: string) =>
    yaml.load(
      renderPipelineExample(
        PIPELINE_EXAMPLES.find((e) => e.id === id)!,
        ruleWith(logsource),
        siem,
      ),
    ) as any;

  it.each([
    ["product: windows\ncategory: process_creation", 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"'],
    ["product: windows\nservice: sysmon", 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"'],
    ["product: windows\nservice: security", 'sourcetype="XmlWinEventLog:Security"'],
    ["product: windows\nservice: system", 'sourcetype="XmlWinEventLog:System"'],
    ["product: windows\nservice: application", 'sourcetype="XmlWinEventLog:Application"'],
    ["product: windows\nservice: powershell", 'sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"'],
    ["product: windows\nservice: taskscheduler", 'sourcetype="XmlWinEventLog:taskscheduler"'],
    ["product: linux\nservice: auditd", "index=linux sourcetype=linux_auditd"],
    ["category: proxy", "index=main sourcetype=proxy"],
  ])("splunk-index for %j uses %s", (logsource, expected) => {
    expect(build("splunk-index", "splunk", logsource).postprocessing[0].template).toContain(expected);
  });

  it.each([
    ["product: windows\ncategory: process_creation", "logs-windows.sysmon_operational-*"],
    ["product: windows\nservice: security", "logs-system.security-*"],
    ["product: windows\nservice: system", "logs-system.system-*"],
    ["product: windows\nservice: powershell", "logs-windows.powershell_operational-*"],
    ["product: windows\nservice: taskscheduler", "logs-windows_taskscheduler-*"],
    ["product: linux\ncategory: process_creation", "logs-linux_process_creation-*"],
  ])("elastic-index for %j uses %s", (logsource, expected) => {
    expect(build("elastic-index", "esql", logsource).transformations[0].val).toBe(expected);
  });

  it.each([
    ["product: windows\ncategory: process_creation", /^#event_simpleName=ProcessRollup2\n\| \{query\}\n/],
    ["product: windows\ncategory: network_connection", /^#event_simpleName=NetworkConnectIP4\n/],
    ["product: windows\ncategory: dns_query", /^#event_simpleName=DnsRequest\n/],
    ["product: windows\ncategory: image_load", /^#event_simpleName=ClassifiedModuleLoad\n/],
    // Not a process event: no ProcessRollup2 filter that could never match
    ["product: windows\ncategory: file_event", /^\{query\}\n\| groupBy/],
    ["product: windows\nservice: security", /^\{query\}\n\| groupBy/],
  ])("logscale-groupby for %j", (logsource, expected) => {
    expect(build("logscale-groupby", "log_scale", logsource).postprocessing[0].template).toMatch(expected);
  });

  it.each(PIPELINE_EXAMPLES.map((e) => [e.id, e] as const))("%s scopes every step to a Windows Security rule's own log source", (_id, example) => {
    const siem = example.siems?.[0] ?? "splunk";
    const doc = yaml.load(renderPipelineExample(example, ruleWith("product: windows\nservice: security"), siem)) as any;
    for (const step of [...(doc.transformations ?? []), ...(doc.postprocessing ?? [])]) {
      for (const cond of step.rule_conditions ?? []) {
        if (cond.type !== "logsource") continue;
        // A logsource condition matches when each key it sets equals the rule's
        for (const key of ["category", "product", "service"]) {
          if (cond[key] !== undefined && example.id !== "sysmon-logsource") {
            expect(cond[key], `${step.id}.${key}`).toBe({ product: "windows", service: "security" }[key]);
          }
        }
      }
    }
  });
});

describe("ruleContext reads YAML like pySigma", () => {
  it("expands merge keys instead of treating << as a field", () => {
    const ctx = ruleContext(
      "title: T\nlogsource:\n  product: windows\ndetection:\n  base: &base\n    Image|endswith: a.exe\n  selection:\n    <<: *base\n    CommandLine: x\n  condition: selection\n",
    );
    expect(ctx.fields).toEqual(["Image", "CommandLine"]);
  });
});
