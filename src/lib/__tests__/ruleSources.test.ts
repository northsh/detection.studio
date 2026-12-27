import { describe, expect, it } from "bun:test";
import { githubUrl, license, publisher, purpose, rawUrl, RULE_SOURCES } from "../ruleSources";

const ref = RULE_SOURCES.find((s) => s.id === "huntress")!.ref;
const huntress = { source: "huntress", path: "huntress/2025/a b/x#1.yml" };
const hunting = { path: "rules-threat-hunting/windows/a.yml" };
const labs = { source: "labs", path: "labs-rules/linux/a.yml" };

describe("rule sources", () => {
  it("are read at one commit each, under ids of their own", () => {
    expect(RULE_SOURCES.filter((s) => !/^[0-9a-f]{40}$/.test(s.ref) || !s.license)).toEqual([]);
    expect(new Set([...RULE_SOURCES.map((s) => s.id), "labs"]).size).toBe(RULE_SOURCES.length + 1);
  });
  it("lead to the text of a rule and to its page on GitHub", () => {
    expect(rawUrl(huntress, "/")).toBe(`https://cdn.jsdelivr.net/gh/huntresslabs/threat-intel@${ref}/2025/a%20b/x%231.yml`);
    expect(githubUrl(huntress)).toBe(`https://github.com/huntresslabs/threat-intel/blob/${ref}/2025/a%20b/x%231.yml`);
    expect(rawUrl(hunting, "/")).toBe("https://cdn.jsdelivr.net/gh/SigmaHQ/sigma@master/rules-threat-hunting/windows/a.yml");
    expect(rawUrl(labs, "/pr-1/")).toBe("/pr-1/labs-rules/linux/a.yml");
  });
  it("name the publisher, the purpose and the license", () => {
    expect([huntress, hunting, labs].map(publisher)).toEqual(["Huntress", "SigmaHQ", "Labs"]);
    expect([huntress, hunting, { source: "1password", path: "1password/epm/hunting/a.yml" }].map(purpose)).toEqual([
      "Detection",
      "Threat hunting",
      "Threat hunting",
    ]);
    expect(license(huntress, "/")).toEqual({ name: "MIT", url: "/rule-licenses/huntress.txt" });
    expect(license(hunting, "/").name).toBe("DRL 1.1");
  });
});
