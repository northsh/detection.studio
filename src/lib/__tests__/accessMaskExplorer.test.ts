import { describe, expect, it } from "bun:test";
import { ALL_ACCESS, PRESETS, RIGHTS, bitTest, regexTest, rightsOf, toHex } from "@/lib/explorables/accessMask";

describe("access mask explorer", () => {
  it("writes masks the way Sysmon does", () => {
    expect(toHex(0x1010)).toBe("0x1010");
    expect(toHex(ALL_ACCESS)).toBe("0x1fffff");
  });

  it("agrees with the bit test for every mask built from the listed rights", () => {
    for (let combo = 0; combo < 2 ** RIGHTS.length; combo++) {
      const mask = RIGHTS.reduce((m, r, i) => (combo & (1 << i) ? m | r.bit : m), 0);
      expect(regexTest(toHex(mask))).toBe(bitTest(mask));
    }
    expect(regexTest(toHex(ALL_ACCESS))).toBe(true);
  });

  it("matches the page's table", () => {
    expect(PRESETS.map((p) => bitTest(p.mask))).toEqual([true, true, true, false, false]);
    expect(rightsOf(0x1010)).toEqual(["VM_READ", "QUERY_LIMITED_INFORMATION"]);
  });
});
