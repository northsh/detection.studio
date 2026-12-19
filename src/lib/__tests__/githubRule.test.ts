import { describe, expect, it } from "bun:test";
import { looksLikeRule, rawRuleUrl, ruleSeed, ruleTitle, studioRuleLink } from "@/lib/githubRule";

const BLOB = "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml";
const RAW = "https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml";

describe("rawRuleUrl", () => {
  it("turns a GitHub blob link into its raw URL", () => {
    expect(rawRuleUrl(BLOB)).toBe(RAW);
  });
  it("keeps encoded spaces and parentheses in the path", () => {
    expect(rawRuleUrl("https://github.com/o/r/blob/main/a%20b%20(c).yml")).toBe("https://raw.githubusercontent.com/o/r/main/a%20b%20(c).yml");
  });
  it("drops a line anchor", () => {
    expect(rawRuleUrl(`${BLOB}#L12`)).toBe(RAW);
  });
  it("accepts a raw URL as is", () => {
    expect(rawRuleUrl(RAW)).toBe(RAW);
  });
  it("ignores folders, other files and other hosts", () => {
    expect(rawRuleUrl("https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/aws")).toBeNull();
    expect(rawRuleUrl("https://github.com/o/r/blob/main/README.md")).toBeNull();
    expect(rawRuleUrl("https://gitlab.com/o/r/blob/main/rule.yml")).toBeNull();
  });
});

describe("studioRuleLink", () => {
  it("encodes the raw URL into the Studio query", () => {
    expect(studioRuleLink(BLOB)).toBe(`/?rule=${encodeURIComponent(RAW)}`);
    expect(studioRuleLink(BLOB, "/repo/pr-3/")).toBe(`/repo/pr-3/?rule=${encodeURIComponent(RAW)}`);
  });
});

describe("rule text", () => {
  const yaml = "title: 'Certutil Download'\nid: 1\nlogsource:\n  product: windows\ndetection:\n  sel:\n    Image|endswith: \\certutil.exe\n  condition: sel\n";
  it("reads the title", () => {
    expect(ruleTitle(yaml)).toBe("Certutil Download");
  });
  it("tells a rule from an error page", () => {
    expect(looksLikeRule(yaml)).toBe(true);
    expect(looksLikeRule("<!DOCTYPE html><title>404</title>")).toBe(false);
  });
  it("seeds a workspace named after the rule", () => {
    const seed = ruleSeed(yaml, RAW);
    expect(seed.name).toBe("Certutil Download");
    expect(seed.files).toEqual([{ name: "proc_creation_win_certutil_download", content: yaml, type: "sigma" }]);
    expect(seed.origin).toBe(RAW);
  });
});
