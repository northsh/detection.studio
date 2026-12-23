/**
 * Converts every pipeline example with the real pySigma backends in Pyodide.
 *
 * SIEM-specific examples are converted with each of their SIEMs and checked
 * for the change they promise; generic examples are converted with every
 * target, across all three pySigma stacks. Installs backends from PyPI, so it
 * is slow and needs network access: it only runs with `bun run test:pipelines`
 * (PIPELINE_INTEGRATION=1), not with the unit tests.
 */
import { beforeAll, describe, expect, it } from "bun:test";
import { PyodideSigmaEngine } from "@northsh/pysigma-node/core";
import { DEFAULT_TARGETS } from "@northsh/pysigma-node/targets";
import { PIPELINE_EXAMPLES, examplesFor, findExample, renderPipelineExample } from "@/templates/pipelines/catalog";

const RULE = `title: Encoded PowerShell
id: 5f3c1c2a-1111-4222-8333-944455556666
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: ' -enc '
  condition: selection
`;

// Cloudflare matches HTTP requests, so its generic examples run on a web rule
const WEB_RULE = `title: Path traversal in a request
id: 5f3c1c2a-1111-4222-8333-944455556667
level: high
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains: '../../'
  condition: selection
`;

// An exact path, which Athena's backend writes with doubled backslashes
const PATH_RULE = RULE.replace("Image|endswith: '\\powershell.exe'", "Image: 'C:\\Windows\\powershell.exe'");

// What each SIEM-specific example must visibly do to the query.
const EXPECTED: Record<string, RegExp> = {
  "splunk-index": /^index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon\/Operational" /,
  "splunk-cim": /process_path=.*process=/,
  "splunk-stats": /\n\| stats count .* by host\n\| convert ctime\(first_seen\)/,
  "splunk-eval-table": /\| eval sigma_rule="Encoded PowerShell", sigma_level="high"\n\| table _time host Image CommandLine/,
  "splunk-lookup": /\| lookup sigma_allowlist\.csv Image OUTPUT allowed\n\| where isnull\(allowed\)$/,
  "splunk-index-time":
    /^earliest=-24h _index_earliest=-15m@m _index_latest=@m Image=.*\n\| eval index_time=strftime\(_indextime, "%F %T"\), index_lag_seconds=_indextime-_time\n\| sort 0 - _indextime$/,
  "elastic-index": /^from logs-windows\.sysmon_operational-\* /,
  "elastic-ecs": /process\.executable.*process\.command_line/,
  "esql-stats": /\n\| STATS events = COUNT\(\*\).* BY host\.name\n\| SORT events DESC$/,
  "esql-keep": /\n\| KEEP @timestamp, host\.name, Image, CommandLine\n\| SORT @timestamp DESC\n\| LIMIT 100$/,
  "esql-relative-time": /^from \* metadata [^\n|]*\n\| WHERE @timestamp >= NOW\(\) - 24 hours\n\| where .*Image.*CommandLine.*$/,
  "lucene-keyword": /Image\.keyword:.*CommandLine\.keyword:/,
  "loki-stream": /^\{job="windows_process_creation", env="prod"\} \| json /,
  "loki-metric": /^sum by \(host\) \(count_over_time\(\{.*\[5m\]\)\) > 0$/,
  "sql-table": /FROM (security_lake\.)?windows_process_creation WHERE/,
  "athena-backslashes": /LOWER\(Image\) = 'c:\\windows\\powershell\.exe' AND LOWER\(CommandLine\) LIKE '% -enc %' ESCAPE '\\'/,
  "sql-columns": /^SELECT timestamp, Image, CommandLine FROM .* ORDER BY timestamp DESC LIMIT 100$/,
  "kusto-defender": /^DeviceProcessEvents\n\| where FolderPath .*ProcessCommandLine/,
  "kusto-custom-log": /^WindowsProcessCreation_CL\n\| where Image_s .*CommandLine_s/,
  "splunk-timechart": /\n\| timechart span=1h count by host limit=10 useother=true$/,
  "splunk-rare": /\n\| stats count dc\(host\) as hosts values\(host\) as host_list by Image\n\| where hosts <= 3\n\| sort 0 hosts count$/,
  "esql-bucket": /\n\| STATS events = COUNT\(\*\) BY hour = BUCKET\(@timestamp, 1 hour\), host\.name\n\| SORT hour DESC, events DESC$/,
  "esql-rare": /\n\| STATS hosts = COUNT_DISTINCT\(host\.name\), events = COUNT\(\*\) BY Image\n\| WHERE hosts <= 3/,
  "loki-rate": /^sum by \(host\) \(rate\(\{.*\} \| json \| .* \[5m\]\)\)$/,
  "loki-topk": /^topk\(10, sum by \(host\) \(count_over_time\(\{.*\[1h\]\)\)\)$/,
  "loki-line-format": / \| line_format "\{\{\.host\}\} Image=\{\{\.Image\}\} CommandLine=\{\{\.CommandLine\}\}"$/,
  "sql-group-by": /^SELECT Image, COUNT\(\*\) AS events FROM .* WHERE .* GROUP BY Image ORDER BY events DESC$/,
  "kusto-hunting":
    /^DeviceProcessEvents\n\| where Timestamp > ago\(7d\)\n\| where FolderPath endswith .*ProcessCommandLine contains .*\n\| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FolderPath, ProcessCommandLine\n\| order by Timestamp desc$/,
  "kusto-custom-detection":
    /^DeviceProcessEvents\n\| where Timestamp > ago\(1h\)\n\| where FolderPath .*\n\| project Timestamp, DeviceId, ReportId, DeviceName, /,
  "kusto-device-info":
    /^DeviceProcessEvents\n.*\n\| where FolderPath .*\n\| join kind=leftouter \(\n    DeviceInfo\n    \| summarize arg_max\(Timestamp, OSPlatform, .*\) by DeviceId\n/,
  "kusto-bin":
    /^DeviceProcessEvents\n\| where Timestamp > ago\(7d\)\n\| where FolderPath .*\n\| summarize Events = count\(\) by bin\(Timestamp, 1h\), DeviceName\n\| render timechart$/,
  "kusto-stacking":
    /^DeviceProcessEvents\n\| where Timestamp > ago\(30d\)\n\| where FolderPath .*\n\| summarize .*make_set\(FolderPath, 5\) by InitiatingProcessFileName, FileName\n\| where Devices <= 3/,
  "kusto-sentinel-security-event":
    /^SecurityEvent\n\| where TimeGenerated > ago\(1d\)\n\| where EventID == 4688\n\| where NewProcessName endswith .*CommandLine contains .*\n\| project TimeGenerated, /,
  "logscale-timechart": /\n\| timeChart\(ComputerName, span=1h, function=count\(\), limit=10\)$/,
  "victorialogs-top": /^_time:1h .* \| stats by \(host\) count\(\) hits \| sort by \(hits desc\) \| limit 10$/,
  "kusto-summarize":
    /^DeviceProcessEvents\n\| where Timestamp > ago\(7d\)\n\| where FolderPath .*\n\| summarize Events = count\(\).* by DeviceName\n\| order by Events desc$/,
  "logscale-groupby": /^#event_simpleName=ProcessRollup2\n\| .*\n\| groupBy\(\[ComputerName, UserName\], function=count\(\)\)$/,
  "victorialogs-stream": /^_stream:\{job="windows_process_creation"\} .* \| stats by \(host\) count\(\) hits$/,
};

// Generic examples whose effect shows in the output of backends that keep the
// rule's field names (others apply their own mapping on top).
const RAW_FIELD_TARGETS = new Set(["splunk", "esql", "lucene", "eql", "sqlite", "clickhouse", "kusto"]);
const GENERIC_EXPECTED: Record<string, RegExp> = {
  "rename-fields": /command_line/,
  "prefix-fields": /winlog\.event_data\.(Image|CommandLine)/,
};

const integration = process.env.PIPELINE_INTEGRATION ? describe : describe.skip;

integration("pipeline examples convert with real backends", () => {
  let engine: PyodideSigmaEngine;
  const timeout = 300_000;

  beforeAll(async () => {
    engine = new PyodideSigmaEngine();
    await engine.init();
  }, timeout);

  it("has an expectation for every SIEM-specific example", () => {
    for (const e of PIPELINE_EXAMPLES.filter((x) => x.siems)) expect(EXPECTED[e.id], e.id).toBeDefined();
  });

  const specific = PIPELINE_EXAMPLES.flatMap((e) => (e.siems ?? []).map((siem) => [e.id, siem] as const));

  it.each(specific)(
    "%s on %s",
    async (id, siem) => {
      const example = findExample(id)!;
      const result = await engine.convert({
        rule: id === "athena-backslashes" ? PATH_RULE : RULE,
        target: siem,
        pipelineYmls: [renderPipelineExample(example, RULE, siem)],
      });
      expect(result.error).toBeUndefined();
      expect(String(result.result)).toMatch(EXPECTED[id]);
    },
    timeout,
  );

  const order = [
    ...DEFAULT_TARGETS.filter((t) => !t.stack),
    ...DEFAULT_TARGETS.filter((t) => t.stack === "v1"),
    ...DEFAULT_TARGETS.filter((t) => t.stack === "legacy"),
  ];

  it.each(order.map((t) => [t.id]))(
    "every generic example converts on %s",
    async (target) => {
      const rule = target === "cloudflare" ? WEB_RULE : RULE;
      const failures: string[] = [];
      for (const example of examplesFor(target).generic) {
        const result = await engine.convert({
          rule,
          target,
          pipelineYmls: [renderPipelineExample(example, rule, target)],
        });
        if (result.error) {
          failures.push(`${example.id}: ${result.error.split("\n").filter(Boolean).slice(-1)[0]}`);
        } else if (RAW_FIELD_TARGETS.has(target) && GENERIC_EXPECTED[example.id] && !GENERIC_EXPECTED[example.id].test(JSON.stringify(result.result))) {
          failures.push(`${example.id}: output does not show the change: ${JSON.stringify(result.result).slice(0, 200)}`);
        }
      }
      expect(failures).toEqual([]);
    },
    timeout,
  );

  it(
    "puts the ES|QL time range straight after FROM, with other examples too",
    async () => {
      const pipelineYmls = ["elastic-index", "esql-stats", "esql-relative-time"].map((id) => renderPipelineExample(findExample(id)!, RULE, "esql"));
      const result = await engine.convert({ rule: RULE, target: "esql", pipelineYmls });
      expect(result.error).toBeUndefined();
      expect(String(result.result)).toMatch(
        /^from logs-windows\.sysmon_operational-\* metadata [^\n|]*\n\| WHERE @timestamp >= NOW\(\) - 24 hours\n\| where .*\n\| STATS /,
      );
    },
    timeout,
  );

  it(
    "drops SIEM-specific examples on other SIEMs",
    async () => {
      const stats = renderPipelineExample(findExample("splunk-stats")!, RULE, "splunk");
      const result = await engine.convert({ rule: RULE, target: "esql", pipelineYmls: [stats] });
      expect(result.error).toBeUndefined();
      expect(String(result.result)).not.toContain("| stats");
    },
    timeout,
  );
});
