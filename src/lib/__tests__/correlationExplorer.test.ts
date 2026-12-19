import { describe, expect, it } from "bun:test";
import { bestWindow, SOURCES } from "../explorables/correlation";

const [burst, slow, vpn] = SOURCES;

describe("bestWindow", () => {
  it("splits a burst across a fixed bucket boundary", () => {
    expect(bestWindow(burst.events, 30, "fixed").count).toBe(6);
  });

  it("finds the whole burst with a sliding window", () => {
    expect(bestWindow(burst.events, 30, "sliding")).toEqual({ from: 24, to: 54, count: 12 });
  });

  it.each([
    [30, 6],
    [60, 12],
  ])("sees %i minutes of the low-and-slow spray as %i accounts", (span, count) => {
    expect(bestWindow(slow.events, span, "sliding").count).toBe(count);
  });

  it("counts each VPN user once, however many times they mistype", () => {
    expect(bestWindow(vpn.events, 60, "fixed").count).toBe(3);
  });
});
