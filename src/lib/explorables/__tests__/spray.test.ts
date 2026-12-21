import { describe, expect, it } from "bun:test";
import { BACKGROUND, SHAPES, catches, groups, type GroupBy } from "../spray";

const shape = (id: string) => [...BACKGROUND, ...SHAPES.find((s) => s.id === id)!.attempts];
const caughtBy = (id: string) => (["ip", "user", "none"] as GroupBy[]).filter((by) => catches(shape(id), by));

describe("spray shapes", () => {
  it("raises nothing on the background alone", () => {
    for (const by of ["ip", "user", "none"] as GroupBy[]) expect(groups(BACKGROUND, by).some((g) => g.fires)).toBe(false);
  });
  it("catches each shape with exactly one grouping", () => {
    expect(caughtBy("spray")).toEqual(["ip", "none"]);
    expect(caughtBy("brute")).toEqual(["user"]);
    expect(caughtBy("distributed")).toEqual(["none"]);
  });
  it("counts distinct accounts per source, not failures", () => {
    const [top] = groups(shape("brute"), "ip");
    expect(top).toMatchObject({ key: "192.0.2.10", count: 6 });
  });
  it("sums failures per account for event_count", () => {
    expect(groups(shape("brute"), "user")[0]).toMatchObject({ key: "alice", count: 14, fires: true });
  });
});
