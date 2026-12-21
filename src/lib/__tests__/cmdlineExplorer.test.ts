import { describe, expect, it } from "bun:test";
import { PRESETS, afterCmd, argTest, argv, containsTest, windashTest } from "@/lib/explorables/cmdline";

const run = (typed: string) => {
  const cl = afterCmd(typed);
  return { cl, contains: containsTest(cl, "-urlcache"), windash: windashTest(cl, "-urlcache"), reads: argTest(argv(cl), "urlcache") };
};

describe("command line explorer", () => {
  it("drops carets outside quotes and keeps the next character", () => {
    expect(afterCmd("c^e^r^t^u^t^i^l")).toBe("certutil");
    expect(afterCmd("a^^b")).toBe("a^b");
    expect(afterCmd('"a^b"')).toBe('"a^b"');
  });

  it("splits arguments on spaces outside quotes and drops the quotes", () => {
    expect(argv('certutil -url"cache" "a b"')).toEqual(["certutil", "-urlcache", "a b"]);
    expect(argv('x ""')).toEqual(["x", ""]);
  });

  it("shows which spelling each test catches", () => {
    const by = Object.fromEntries(PRESETS.map((p) => [p.id, run(p.typed)]));
    expect(by.plain).toMatchObject({ contains: true, windash: true, reads: true });
    expect(by.slash).toMatchObject({ contains: false, windash: true, reads: true });
    expect(by.caret).toMatchObject({ contains: true, windash: true, reads: true });
    expect(by.quote).toMatchObject({ contains: false, windash: false, reads: true });
    expect(by.dash).toMatchObject({ contains: false, windash: true, reads: true });
  });
});
