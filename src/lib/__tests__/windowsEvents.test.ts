import { describe, expect, it } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { flattenWindowsEvent, flattenWindowsJson } from "@/lib/windowsEvents";

describe("flattenWindowsEvent", () => {
  it("lifts the event's fields and its header to one level", () => {
    const event = {
      Event: {
        System: {
          Provider: { "#attributes": { Name: "Microsoft-Windows-Security-Auditing" } },
          EventID: { "#attributes": { Qualifiers: 0 }, "#text": 4624 },
          TimeCreated: { "#attributes": { SystemTime: "2026-12-22T03:43:46Z" } },
          Execution: { "#attributes": { ProcessID: 624, ThreadID: 684 } },
          Channel: "Security",
          Computer: "PC-A",
          Security: null,
        },
        EventData: { "#attributes": { Name: "x" }, LogonType: 3, Data: { "#text": ["a", "b"] } },
      },
    };
    expect(flattenWindowsEvent(event)).toEqual({
      LogonType: 3,
      Data: ["a", "b"],
      EventID: 4624,
      Channel: "Security",
      Computer: "PC-A",
      Provider_Name: "Microsoft-Windows-Security-Auditing",
      TimeCreated: "2026-12-22T03:43:46Z",
      ExecutionProcessID: 624,
      ExecutionThreadID: 684,
    });
  });

  it("reads the fields an event keeps under UserData", () => {
    const event = {
      Event: { System: { EventID: 1102, Channel: "Security" }, UserData: { LogFileCleared: { "#attributes": { xmlns: "x" }, SubjectUserName: "admin" } } },
    };
    expect(flattenWindowsEvent(event)).toEqual({ EventID: 1102, Channel: "Security", SubjectUserName: "admin" });
  });

  it.each([[{ EventID: 1, Image: "a" }], [{ Event: "text" }], [null], ["text"], [4], [[]]])("leaves %j as it is", (event) => {
    expect(flattenWindowsEvent(event)).toEqual(event);
  });

  it("keeps a line that is not JSON", () => {
    expect(flattenWindowsJson('{"a":1}\n{"b":2}\n')).toBe('{"a":1}\n{"b":2}');
    expect(flattenWindowsJson("not json")).toBe("not json");
  });
});

// SigmaHQ keeps each rule's test event as the original log and as JSON. Its repository is cloned for the rule index
const test = ".sigma-repo/regression_data/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery/97a80ec7-0e2f-4d05-9ef4-65760e634f6b";
const wasm = "src/lib/evtx-wasm/pkg/evtx_wasm";
describe.if(existsSync(`${test}.evtx`) && existsSync(`${wasm}_bg.wasm`))("the EVTX reader", () => {
  it("gives the fields SigmaHQ's own export has", async () => {
    const { initSync, parse } = await import("@/lib/evtx-wasm/pkg/evtx_wasm");
    initSync({ module: readFileSync(`${wasm}_bg.wasm`) });
    const log = parse(readFileSync(`${test}.evtx`));
    expect([log.records, log.unreadable]).toEqual([1, 0]);
    const event = JSON.parse(flattenWindowsJson(log.ndjson));
    const exported = JSON.parse(flattenWindowsJson(readFileSync(`${test}.json`, "utf8")));
    for (const field of ["EventID", "Channel", "Image", "CommandLine", "User", "Hashes", "ProcessId"]) expect(event[field]).toEqual(exported[field]);
    expect(event.Image).toEndWith("whoami.exe");
  });
});
