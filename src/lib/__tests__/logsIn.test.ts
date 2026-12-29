import { expect, it } from "bun:test";
import { logsIn, readsOneOf } from "@/lib/insights/logsIn";

const process = { Channel: "Microsoft-Windows-Sysmon/Operational", EventID: 1, Image: "C:\\Windows\\System32\\cmd.exe" };

it("names the logs of Windows and Linux events", () => {
  expect(logsIn([process, { Channel: "Security", EventID: 4624 }])).toEqual(["windows/process_creation", "windows/security", "windows/sysmon"]);
  expect(logsIn([{ type: "SYSCALL" }, { Image: "/usr/bin/id" }])).toEqual(["linux/auditd", "linux/process_creation"]);
});

it("does not guess for events in another shape", () => {
  expect(logsIn([{ eventSource: "iam.amazonaws.com" }, { type: "event" }, { process: { name: "cmd.exe" } }])).toEqual([]);
});

it("finds the rules that read them", () => {
  const logs = logsIn([process]);
  expect(readsOneOf({ product: "windows", category: "process_creation" }, logs)).toBe(true);
  expect(readsOneOf({ product: "linux", category: "process_creation" }, logs)).toBe(false);
  expect(readsOneOf({ category: "process_creation" }, logs)).toBe(true);
  expect(readsOneOf({ product: "windows" }, logs)).toBe(false);
});
