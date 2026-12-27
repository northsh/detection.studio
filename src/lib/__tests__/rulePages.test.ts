import { describe, expect, it } from "bun:test";
import { ruleCard } from "../../../scripts/rule-pages";
import type { SigmaRule } from "../../stores/SigmaBrowserStore";
import { rulePageHtml, ruleShareUrl } from "../rulePages";

const id = "054b5068-80da-5fb6-951d-8596ac0ef561";
const rule: SigmaRule = {
  id,
  title: "Encoded PowerShell",
  description: "Detects\n  encoding",
  status: "test",
  author: "A",
  date: "",
  modified: "",
  tags: ["attack.t1059.001", "attack.execution"],
  level: "high",
  path: "rustinel/rules/a.yml",
  source: "rustinel",
  logsource: { product: "windows", category: "process_creation" },
};

describe("rulePageHtml", () => {
  it("names the rule and its image, and sends a reader on to the browser", () => {
    const html = rulePageHtml(rule, "Rustinel");
    expect(html).toContain('<meta property="og:title" content="Encoded PowerShell">');
    expect(html).toContain('<meta property="og:description" content="Detects encoding">');
    expect(html).toContain(`<meta property="og:image" content="https://detection.studio/rules/${id}.png">`);
    expect(html).toContain(`location.replace("/browser?ruleId=${id}")`);
  });
  it("keeps markup in somebody else's rule from becoming markup of the page", () => {
    const html = rulePageHtml({ id, title: '"><script>alert(1)</script>', description: "</title><img src=x onerror='a'>" }, "X");
    expect(html.match(/<script>/g)).toHaveLength(1);
    expect(html).not.toContain("<img");
    expect(html).toContain("&quot;&gt;&lt;script&gt;");
    expect(() => rulePageHtml({ ...rule, id: '");alert(1)//' }, "X")).toThrow();
  });
});

describe("ruleShareUrl", () => {
  const at = (origin: string) => new URL(`${origin}/browser?ruleId=${id}`);
  it("gives the page with the preview on the live site only", () => {
    expect(ruleShareUrl(rule, at("https://detection.studio"))).toBe(`https://detection.studio/rules/${id}.html`);
    expect(ruleShareUrl(rule, at("http://localhost:5199"))).toBe(`http://localhost:5199/browser?ruleId=${id}`);
    expect(ruleShareUrl(null, new URL("https://detection.studio/browser"))).toBe("https://detection.studio/browser");
  });
});

describe("ruleCard", () => {
  it("shows the severity, the source and the detection, indented by two", () => {
    const card = ruleCard(rule, "title: x\ndetection:\n    selection:\n        Image: a\n    condition: selection\nlevel: high\n");
    expect(card).toMatchObject({
      label: "high severity",
      footer: "Rustinel · Windows, Process creation",
      attack: ["T1059.001"],
      rule: ["detection:", "  selection:", "    Image: a", "  condition: selection"],
    });
  });
  it("shows a correlation before the rule it counts", () => {
    expect(ruleCard(rule, "detection:\n  a: 1\n---\ncorrelation:\n  type: event_count\n").rule).toEqual(["correlation:", "  type: event_count"]);
  });
});
