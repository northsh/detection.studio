/** Raw logs of Labs runs as the events rules read. All data is invented. */
import { describe, expect, it } from "bun:test";
import { flattenRawLog } from "@/lib/rawLog";
import { withFirst } from "@/lib/runLog";
import { labsSeed, logRun, type LabsDetail } from "@/lib/labs";

const flat = (...raw: object[]) =>
  flattenRawLog(raw.map((e) => JSON.stringify(e)).join("\n"))
    .split("\n")
    .map((line) => JSON.parse(line));

describe("a raw log", () => {
  it("joins the audit records of a command, and knows its parent", () => {
    const call = (serial: number, pid: string, ppid: string, exe: string) => ({
      type: "SYSCALL",
      serial,
      timestamp: serial,
      success: "yes",
      pid,
      ppid,
      exe,
      UID: "root",
    });
    const events = flat(
      call(1, "10", "1", "/usr/bin/bash"),
      { type: "EXECVE", serial: 1, timestamp: 1, argc: "2", a0: "bash", a1: "x.sh" },
      call(2, "11", "10", "/usr/bin/id"),
      { type: "EXECVE", serial: 2, timestamp: 2, argc: "3", a0: "id", a1: "-" },
      { type: "EXECVE", serial: 2, timestamp: 2, a1: "u", a2: "root" },
    );
    expect(events).toHaveLength(6);
    expect(events.at(-1)).toMatchObject({
      Image: "/usr/bin/id",
      CommandLine: "id -u root",
      ParentImage: "/usr/bin/bash",
      ParentCommandLine: "bash x.sh",
      User: "root",
    });
  });

  it("gives a Windows process event without Sysmon the names Sigma uses", () => {
    const System = { Channel: "Security", EventID: 4688, TimeCreated: { "#attributes": { SystemTime: "2026-01-01T00:00:00Z" } } };
    expect(flat({ Event: { System, EventData: { NewProcessName: "C:\\a.exe", CommandLine: "a" } } })[0]).toMatchObject({ Image: "C:\\a.exe", EventID: 4688 });
  });

  it("names the values of Sysmon for Linux", () => {
    const Data = [{ "#attributes": { Name: "Image" }, "#text": "/bin/touch" }, { "#attributes": { Name: "User" } }];
    expect(flat({ Event: { System: { EventID: 11 }, EventData: { Data } } })[0]).toMatchObject({ EventID: 11, Image: "/bin/touch", User: "" });
  });

  it("reads a process start of eslogger", () => {
    const process = { audit_token: { pid: 5, euid: 0 }, original_ppid: 4, executable: { path: "/bin/zsh" } };
    const target = { executable: { path: "/usr/bin/id" }, audit_token: { euid: 501 } };
    const [event] = flat({ mach_time: 1, time: "2026-01-01T00:00:00Z", process, event: { exec: { target, args: ["id", "-u"], cwd: { path: "/tmp" } } } });
    expect(event).toMatchObject({ Image: "/usr/bin/id", CommandLine: "id -u", User: "501", ParentProcessId: 4, CurrentDirectory: "/tmp" });
  });
});

describe("opening a match", () => {
  it("puts the matched event first when the log is from another recording", () => {
    expect(withFirst('{"b":1,"a":2}', '{"a":2,"b":1}')).toBe('{"b":1,"a":2}');
    expect(withFirst('{"a":1}', '{"a":2}')).toBe('{"a":2}\n{"a":1}');
  });

  it("takes the chosen run, or else one that logged the match", () => {
    const run = (system: string, rules: string[], log = true) => ({
      system,
      logging: "x",
      exit: 0,
      events: 1,
      rules,
      ...(log && { log: { hash: "h", events: 1, bytes: 1 } }),
    });
    const [a, b, c] = [run("a", []), run("b", ["r"]), run("c", ["r"], false)];
    const test = { system: "a", logging: "x", runs: [a, b, c] } as unknown as LabsDetail;
    expect([logRun(test, "r"), logRun(test, "other"), logRun(test, "r", a), logRun(test, "r", c)]).toEqual([b, a, a, undefined]);
  });

  it("keeps where the log is", () => {
    const rule = { title: "A", level: "high", source: "labs", path: "a.yml", log: "x" } as const;
    expect(labsSeed("T1-1", rule, "title: A", "{}", "splunk", { url: "u" }).log).toEqual({ url: "u" });
  });
});
