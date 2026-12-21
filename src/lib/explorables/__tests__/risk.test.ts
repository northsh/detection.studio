import { describe, expect, it } from "bun:test";
import { HOSTS, contributions, firesAt, total } from "../risk";

const host = (id: string) => HOSTS.find((h) => h.id === id)!.events;

describe("risk incident rules", () => {
  it("fires on the intrusion under every rule, the distinct count last", () => {
    expect(firesAt(host("intrusion"), "sum")).toBe(9.5);
    expect(firesAt(host("intrusion"), "capped")).toBe(9.5);
    expect(firesAt(host("intrusion"), "distinct")).toBe(11);
  });
  it("lets one noisy rule cross a plain sum, and not the capped sum or the distinct count", () => {
    expect(total(host("noisy"), "sum")).toBe(300);
    expect(firesAt(host("noisy"), "sum")).toBe(7);
    expect(total(host("noisy"), "capped")).toBe(75);
    expect(firesAt(host("noisy"), "capped")).toBeNull();
    expect(firesAt(host("noisy"), "distinct")).toBeNull();
  });
  it("misses a two-rule intrusion when counting distinct rules", () => {
    expect(firesAt(host("credential"), "sum")).toBe(14);
    expect(firesAt(host("credential"), "distinct")).toBeNull();
  });
  it("caps a rule at three times its highest score", () => {
    const [c] = contributions(host("noisy"), "capped");
    expect(c).toMatchObject({ raw: 300, counted: 75 });
  });
});
