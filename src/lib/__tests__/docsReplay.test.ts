import { beforeAll, describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { correlate, initSync } from "@/lib/rsigma-wasm/pkg/rsigma_wasm";
import { correlateData, correlationYaml } from "@/lib/correlationRules";
import { replayData } from "@/lib/docsExamples";
import { duration, parseReplay } from "@/lib/docsReplay";

const BASE = `title: Failed logon
name: failed_logon
logsource: { product: windows, service: security }
detection:
  selection: { EventID: 4625 }
  condition: selection`;
const count = (n: number, extra = "") => `title: Many failed logons
correlation:
  type: event_count
  rules: [failed_logon]
  group-by: [IpAddress]
  timespan: 10m
  condition: { gte: ${n} }${extra}`;

const replay = (runs: unknown[]) => JSON.stringify(runs);
const tries = (times: number, alert: boolean) => ({
  note: `${times} tries`,
  alert,
  every: "10s",
  events: [{ _times: times, EventID: 4625, IpAddress: "192.0.2.7" }],
});

beforeAll(() => {
  initSync({ module: readFileSync(fileURLToPath(new URL("../rsigma-wasm/pkg/rsigma_wasm_bg.wasm", import.meta.url))) });
});

describe("parseReplay", () => {
  it("repeats and numbers events, spaced by the run's interval", () => {
    const [run] = parseReplay(
      replay([{ note: "spray", alert: true, every: "30s", events: [{ _times: 3, user: "user{n}", nested: { id: "{n}" } }, { user: "last" }] }]),
    );
    expect(run.events.map((e) => [e["@timestamp"], e.user])).toEqual([
      ["2026-01-15T09:00:00.000Z", "user1"],
      ["2026-01-15T09:00:30.000Z", "user2"],
      ["2026-01-15T09:01:00.000Z", "user3"],
      ["2026-01-15T09:01:30.000Z", "last"],
    ]);
    expect(run.events[1].nested).toEqual({ id: "2" });
    expect(run.events[0]._times).toBeUndefined();
    expect(run.seconds).toBe(90);
  });

  it("starts each run on a later day, so runs share no window in one stream", () => {
    const runs = parseReplay(replay([{ note: "slow", alert: false, every: "30h", events: [{ _times: 3 }] }, tries(1, false)]));
    const gap = Date.parse(String(runs[1].events[0]["@timestamp"])) - Date.parse(String(runs[0].events[2]["@timestamp"]));
    expect(gap).toBeGreaterThan(86_400_000);
  });

  it("rejects a run without a verdict and a time it cannot read", () => {
    expect(() => parseReplay(replay([{ note: "x", events: [{}] }]))).toThrow("needs a note");
    expect(() => parseReplay(replay([{ note: "x", alert: true, every: "soon", events: [{}] }]))).toThrow("not a time");
  });
});

describe("duration", () => {
  it.each([
    [1, "1 second"],
    [21, "21 seconds"],
    [270, "4.5 minutes"],
    [3600, "60 minutes"],
    [14400, "4 hours"],
  ])("%d is %s", (s, text) => expect(duration(s)).toBe(text));
});

describe("a correlation in the Studio", () => {
  const fired = async (rule: string, files: string[], json: string) => {
    const rules = correlationYaml(rule, files);
    if ("error" in rules) throw new Error(rules.error);
    const out = await correlateData(rules.yaml, replayData(json)!.ndjson, async (events) => JSON.parse(correlate(rules.yaml, events, "[]", "[]", "")));
    return out.correlations.map((c: { index: number }) => c.index);
  };

  it("counts each event once when the file holds its base rule too", async () => {
    const file = `${BASE}\n---\n${count(20)}`;
    expect(await fired(file, [file], replay([tries(20, true)]))).toEqual([19]);
    expect(await fired(file, [file], replay([tries(19, false)]))).toEqual([]);
  });

  it("finds the rules it counts in other files", async () => {
    expect(await fired(count(5), [BASE, count(5)], replay([tries(5, true)]))).toEqual([4]);
    expect(correlationYaml(count(5), [])).toEqual({ error: expect.stringContaining('"failed_logon"') });
  });

  it("counts distinct rules by event_type, as Splunk output names them", async () => {
    const other = BASE.replace("Failed logon", "Log cleared").replace("failed_logon", "log_cleared").replace("4625", "1102");
    const file = `${BASE}\n---\n${other}\n---\n${count(2).replace("event_count", "value_count").replace("[failed_logon]", "[failed_logon, log_cleared]").replace("{ gte: 2 }", "\n    field: event_type\n    gte: 2")}`;
    const mixed = {
      note: "both",
      alert: true,
      every: "1m",
      events: [{ EventID: 4625, IpAddress: "192.0.2.7" }, { EventID: 4624 }, { EventID: 1102, IpAddress: "192.0.2.7" }],
    };
    expect(await fired(file, [file], replay([mixed]))).toEqual([2]);
    expect(await fired(file, [file], replay([tries(9, false)]))).toEqual([]);
  });
});
