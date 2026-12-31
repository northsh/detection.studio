import { describe, expect, it } from "bun:test";
import { matching, matchOf, techniques, testAt, toggled, topValue, withModifiers, withoutTest, withTop } from "@/lib/ruleMenu";
import { SigmaRule } from "@/lib/sigmaEdit";

const RULE = `title: Curl # keep
status: test
tags:
    - attack.t1059.001
    - attack.execution
logsource:
    product: windows
detection:
    selection:
        Image|endswith: # downloaders
            - '\\curl.exe'
            - '\\wget.exe'
        CommandLine|contains|windash: ' -o '
    listed:
        - User: bob
          Host: a
        - User: eve
    condition: selection or listed
`;
const at = (needle: string, text = RULE) => testAt(text, text.indexOf(needle));

describe("the test under the cursor", () => {
  it.each([
    ["wget", "Image", ["endswith"], 2],
    ["# downloaders", "Image", ["endswith"], 2],
    ["' -o '", "CommandLine", ["contains", "windash"], 1],
    ["        CommandLine", "CommandLine", ["contains", "windash"], 1],
    ["bob", "User", [], 1],
  ])("on %s", (needle, field, modifiers, values) => expect(at(needle)).toMatchObject({ field, modifiers, values }));
  it.each(["title", "product", "selection:", "condition"])("is none on %s", (needle) => expect(at(needle)).toBeNull());
  it("is none in YAML that does not parse", () => expect(testAt("detection:\n  a: [\n", 12)).toBeNull());
  it("is found in the second rule of a file", () => {
    const two = `${RULE}---\n${RULE.replace("wget", "certutil")}`;
    const test = at("certutil", two)!;
    expect(withModifiers(two, test, ["contains"])).toBe(two.slice(0, test.key[0]) + two.slice(test.key[0]).replace("Image|endswith", "Image|contains"));
  });
});

describe("changing a test", () => {
  it("changes the key and nothing else", () => {
    const test = at("wget")!;
    expect(withModifiers(RULE, test, matching(test, "contains"))).toBe(RULE.replace("Image|endswith", "Image|contains"));
    expect(withModifiers(RULE, test, toggled(test, "all"))).toBe(RULE.replace("Image|endswith", "Image|endswith|all"));
  });
  it("drops what the new comparison cannot use", () => {
    const test = at("' -o '")!;
    expect(matchOf(test)).toBe("contains");
    expect([matching(test, ""), matching(test, "re"), matching(test, "endswith")]).toEqual([[], ["re"], ["endswith", "windash"]]);
  });
  it("leaves other kinds of tests alone", () => expect(matchOf({ ...at("wget")!, modifiers: ["cidr"] })).toBeUndefined());
  it("keeps the key's quotes", () => {
    const quoted = RULE.replace("CommandLine|contains|windash", '"CommandLine|contains"');
    expect(withModifiers(quoted, at("' -o '", quoted)!, ["re"])).toContain('"CommandLine|re": ');
  });
  it("refuses a key the selection already has", () => {
    const twice = RULE.replace("CommandLine|contains|windash", "Image|contains");
    expect(withModifiers(twice, at("wget", twice)!, ["contains"])).toBeNull();
  });
  it.each([
    ["wget", ["CommandLine|contains|windash", "User", "Host", "User"]],
    ["' -o '", ["Image|endswith", "User", "Host", "User"]],
    ["bob", ["Image|endswith", "CommandLine|contains|windash", "Host", "User"]],
    ["Host", ["Image|endswith", "CommandLine|contains|windash", "User", "User"]],
  ])("removes the one on %s", (needle, left) => {
    const next = withoutTest(RULE, at(needle)!);
    expect(SigmaRule.parse(next).selections.flatMap((s) => s.groups.flat().map((i) => i.key))).toEqual(left);
  });
  it("keeps the only test of a selection", () => expect(at("eve")!.cut).toBeUndefined());
});

describe("keys at the top", () => {
  it("reads and replaces a value beside its comment", () => {
    expect(topValue(RULE, "title")).toBe("Curl");
    expect(withTop(RULE, "title", "Wget")).toBe(RULE.replace("Curl", "Wget"));
    expect(withTop("title: a\nid:\nlevel: low\n", "id", "x")).toBe("title: a\nid: x\nlevel: low\n");
  });
  it("adds a missing key where SigmaHQ writes it", () => {
    expect(withTop(RULE, "id", "x")).toBe(RULE.replace("# keep\n", "# keep\nid: x\n"));
    expect(withTop(RULE, "modified", "2026-12-30")).toBe(RULE.replace("status: test\n", "status: test\nmodified: 2026-12-30\n"));
    expect(withTop(RULE, "level", "high")).toBe(`${RULE.trimEnd()}\nlevel: high\n`);
  });
  it("changes the rule the cursor is in", () => {
    const two = "title: a\nlevel: low\n---\ntitle: b\nlevel: low\n";
    expect(withTop(two, "level", "high", two.indexOf("title: b"))).toBe("title: a\nlevel: low\n---\ntitle: b\nlevel: high\n");
    expect(withTop(two, "level", "high", 2)).toBe("title: a\nlevel: high\n---\ntitle: b\nlevel: low\n");
  });
  it("lists the techniques", () => expect(techniques(RULE)).toEqual(["T1059.001"]));
});
