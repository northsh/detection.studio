import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { findDatasets, rankDatasets, splitEvents } from "@/lib/insights/datasets";
import { logOf, partOf, partsFor, reads, type Part } from "@/lib/insights/logSource";
import type { LabsTechnique } from "@/lib/labs";

const sysmon = (EventID: number, more = {}) => ({ Channel: "Microsoft-Windows-Sysmon/Operational", EventID, ...more });
const script = { Channel: "Microsoft-Windows-PowerShell/Operational", EventID: 4104, ScriptBlockText: "x" };

describe("log sources of an event", () => {
  it.each([
    [sysmon(1), { product: "windows", category: "process_creation" }, true],
    [sysmon(1), { product: "windows", service: "sysmon" }, true],
    [sysmon(1), { category: "process_creation" }, true],
    [sysmon(1), { product: "linux", category: "process_creation" }, false],
    [{ Channel: "Security", EventID: 4688 }, { product: "windows", category: "process_creation" }, true],
    [{ Channel: "Security", EventID: 4624 }, { product: "windows", service: "security" }, true],
    [sysmon(12, { EventType: "DeleteKey" }), { product: "windows", category: "registry_delete" }, true],
    [sysmon(12, { EventType: "DeleteKey" }), { product: "windows", category: "registry_add" }, false],
    [script, { product: "windows", category: "ps_script" }, true],
    [script, { product: "windows", category: "ps_module" }, false],
    [{ Image: "/bin/sh" }, { product: "linux", category: "process_creation" }, true],
    [{ type: "EXECVE", a0: "sh" }, { product: "linux", service: "auditd" }, true],
    [{ Image: "/bin/sh", CommandLine: "sh", SigningId: "com.apple.sh" }, { product: "macos", category: "process_creation" }, true],
    [{ Image: "/bin/sh", CommandLine: "sh", SigningId: "com.apple.sh" }, { product: "linux", category: "process_creation" }, false],
    [{ Image: "/bin/cp", TargetFilename: "/Users/a/x" }, { product: "macos", category: "file_event" }, true],
    [{ Image: "/usr/bin/sudo", EventType: "sudo", SigningId: "x" }, { product: "macos", service: "endpoint-security" }, true],
    [sysmon(1), {}, false],
  ])("%j with %j: %p", (event, source, expected) => {
    expect(reads(source, logOf(event))).toBe(expected);
  });

  it("names no recordings for logs Labs does not record", () => {
    for (const source of [{}, { product: "aws", service: "cloudtrail" }, { category: "antivirus" }, { category: "webserver" }])
      expect(partsFor(source)).toEqual([]);
  });
});

const techniques: LabsTechnique[] = readdirSync("public/labs/techniques").map((f) => JSON.parse(readFileSync(`public/labs/techniques/${f}`, "utf8")));
const parts = splitEvents(techniques);

describe("the published recordings", () => {
  it("keep every event a rule can read in a part the rule downloads", () => {
    const sources = techniques.flatMap((t) => t.events.map(logOf));
    for (const log of sources) {
      const asked = [
        { product: log.product },
        ...log.categories.map((category) => ({ product: log.product, category })),
        ...log.services.map((service) => ({ product: log.product, service })),
      ];
      for (const source of asked) expect(partsFor(source)).toContain(partOf(log));
    }
  });

  it("tell a Mac's events from all others", () => {
    for (const t of techniques)
      for (const test of Object.values(t.tests))
        for (const hit of test.rules)
          expect([t.id, hit.event, logOf(t.events[hit.event]).product === "macos"]).toEqual([t.id, hit.event, (hit.on ?? test.platform) === "macos"]);
  });

  it("list every test with its events", () => {
    const listed = new Set(Object.values(parts).flatMap((p) => p.tests.map((t) => t.id)));
    const recorded = techniques.flatMap((t) =>
      Object.entries(t.tests)
        .filter(([, d]) => d.rules.length)
        .map(([id]) => id),
    );
    expect(recorded.filter((id) => !listed.has(id))).toEqual([]);
    for (const part of Object.values(parts)) for (const t of part.tests) for (const e of t.events) expect(part.events[e]).toBeDefined();
  });

  it("are found by what the rule matches, whatever its tags say", async () => {
    const load = async (part: Part) => parts[part];
    const evaluate = async (text: string) => ({
      matches: (JSON.parse(text) as { CommandLine?: string }[]).flatMap((e, index) => (/whoami/.test(e.CommandLine ?? "") ? [{ index }] : [])),
    });
    const { datasets } = await findDatasets({ product: "windows", category: "process_creation" }, [], load, evaluate);
    expect(datasets[0].matched).toBeGreaterThan(0);
    expect(datasets.some((d) => !d.matched)).toBe(true);
    expect((await findDatasets({ product: "okta" }, [], load, evaluate)).datasets).toEqual([]);
  });
});

describe("rankDatasets", () => {
  const test = (id: string, events: string[], own: string[] = []) => ({ id, name: id, total: events.length, events, own });
  it("puts matches first, then the rule's technique, and lists shared events once", () => {
    const tests = [
      test("T1003-1", ["a"]),
      test("T1059.003-2", ["b"]),
      test("T1033-1", ["c", "d"]),
      test("T1033-2", ["c", "e"], ["c"]),
      test("T1007-9", ["a"], ["a"]),
      test("T1105-1", ["f", "c", "g"]),
      test("T1105-2", ["g"]),
    ];
    expect(rankDatasets(tests, new Set(["c", "g"]), ["T1059"]).map((d) => [d.id, d.matched, d.tagged])).toEqual([
      ["T1033-2", 1, false],
      ["T1105-1", 2, false],
      ["T1105-2", 1, false],
      ["T1059.003-2", 0, true],
      ["T1007-9", 0, false],
    ]);
  });
});
