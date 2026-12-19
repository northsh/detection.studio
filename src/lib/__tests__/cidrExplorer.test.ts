import { describe, expect, it } from "bun:test";
import { firstMismatch, formatIp, inCidr, parseIp, range } from "../explorables/cidr";

const ip = (s: string) => parseIp(s)!;

describe("cidr", () => {
  it.each([
    ["172.16.0.0", 12, "172.16.0.0", "172.31.255.255"],
    ["10.1.2.3", 8, "10.0.0.0", "10.255.255.255"],
    ["192.168.77.1", 16, "192.168.0.0", "192.168.255.255"],
    ["203.0.113.9", 32, "203.0.113.9", "203.0.113.9"],
    ["8.8.8.8", 0, "0.0.0.0", "255.255.255.255"],
  ])("%s/%i spans %s to %s", (base, prefix, first, last) => {
    const r = range(ip(base), prefix);
    expect([formatIp(r.first), formatIp(r.last)]).toEqual([first, last]);
  });

  it.each([
    ["172.31.255.1", true],
    ["172.32.0.1", false],
    ["172.100.4.5", false],
    ["172.15.0.1", false],
  ])("172.16.0.0/12 contains %s: %s", (addr, expected) => expect(inCidr(ip(addr), ip("172.16.0.0"), 12)).toBe(expected));

  it("finds the first network bit that differs", () => {
    expect(firstMismatch(ip("172.32.0.1"), ip("172.16.0.0"), 12)).toBe(10);
    expect(firstMismatch(ip("172.20.0.1"), ip("172.16.0.0"), 12)).toBe(-1);
  });

  it.each(["1.2.3", "256.1.1.1", "a.b.c.d", ""])("rejects %j", (bad) => expect(parseIp(bad)).toBeNull());
});
