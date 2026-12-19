import { describe, expect, it } from "bun:test";
import { fragments, layout, plainBase64 } from "../explorables/base64";

// Fragments pySigma's base64offset produced for these values (see the docs' encoded page)
describe.each([
  ["http://", false, ["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"]],
  ["https://", false, ["aHR0cHM6Ly", "h0dHBzOi8v", "odHRwczovL"]],
  ["http://", true, ["aAB0AHQAcAA6AC8ALw", "gAdAB0AHAAOgAvAC8A", "oAHQAdABwADoALwAvA"]],
])("base64offset of %j (wide %s)", (text, wide, expected) => {
  it("matches pySigma's fragments", () => expect(fragments(text, wide)).toEqual(expected));
});

describe("layout", () => {
  it("encodes http with no context to aHR0cA", () => {
    const l = layout("http", 0, false);
    expect(
      l.groups
        .slice(0, 5)
        .map((g) => g.char)
        .join(""),
    ).toBe("aHR0c");
    expect(l.fragment).toBe("aHR0c");
  });

  it.each([0, 1, 2])("puts %i context bytes before the value and ends on a whole group", (offset) => {
    const l = layout("http://", offset, false);
    expect(l.bytes.slice(0, offset).every((b) => b.owner === -1)).toBe(true);
    expect(l.bytes[offset].owner).toBe(0);
    expect(l.bytes.length % 3).toBe(0);
    expect(l.bytes.at(-1)!.owner).toBe(-2);
  });

  it("marks groups that mix value and context bits as unstable", () => {
    const l = layout("http://", 1, false);
    expect(l.groups[0].stable).toBe(false);
    expect(l.groups[1]).toMatchObject({ stable: false, owners: [-1, 0] });
  });

  it("gives every byte of a UTF-16 character the same owner", () => {
    const l = layout("hi", 0, true);
    expect(l.bytes.slice(0, 4).map((b) => b.owner)).toEqual([0, 0, 1, 1]);
    expect(l.bytes[1].value).toBe(0);
  });
});

describe("plainBase64", () => {
  it.each([
    ["http", false, "aHR0cA=="],
    ["http://", false, "aHR0cDovLw=="],
  ])("encodes %j once, with padding", (text, wide, out) => expect(plainBase64(text, wide)).toBe(out));
});
