import { describe, expect, it } from "bun:test";
import { CHAINS, RULES, firesOn, hops } from "@/lib/explorables/processTree";

const rule = (id: string) => RULES.find((r) => r.id === id)!;
const chain = (id: string) => CHAINS.find((c) => c.id === id)!.procs;

describe("process tree explorer", () => {
  it("turns a chain into one event per hop", () => {
    expect(hops(chain("cmd")).map((h) => `${h.parent.image}>${h.child.image}`)).toEqual(["w3wp.exe>cmd.exe", "cmd.exe>whoami.exe"]);
  });

  it("matches the page: the pair rule catches only the direct launch", () => {
    expect(CHAINS.map((c) => firesOn(rule("pair"), c.procs))).toEqual([true, false, false, false]);
  });

  it("catches cmd and PowerShell on the first hop, and misses the batch file", () => {
    expect(CHAINS.map((c) => firesOn(rule("first"), c.procs))).toEqual([true, true, true, false]);
    expect(CHAINS.map((c) => firesOn(rule("shell"), c.procs))).toEqual([true, true, true, true]);
  });
});
