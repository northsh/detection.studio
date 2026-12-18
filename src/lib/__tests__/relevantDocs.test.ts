import { describe, it, expect } from "vitest";
import { relevantDocs, type StudioContext } from "@/lib/relevantDocs";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ALL = () => true;
// Every docs page that has a file (the sidebar also requires it to be in the nav)
const PAGES_DIR = fileURLToPath(new URL("../../docs/pages", import.meta.url));
const live = new Set(
  (readdirSync(PAGES_DIR, { recursive: true }) as string[])
    .filter((f) => f.endsWith(".md"))
    .map((f) => f.replace(/\.md$/, "").replace(/(^|\/)index$/, "")),
);
const LIVE = (path: string) => live.has(path);

describe("relevantDocs", () => {
  it.each<[string, StudioContext, string[]]>([
    ["Splunk leads with its track", { siem: "splunk" }, ["splunk", "splunk/tuning"]],
    ["every Elastic dialect gets the Elastic track", { siem: "eql" }, ["elastic", "elastic/tuning"]],
    ["ES|QL", { siem: "esql" }, ["elastic", "elastic/tuning"]],
    ["Kusto gets Defender", { siem: "kusto" }, ["defender", "sentinel"]],
    ["Kusto for Defender tables", { siem: "kusto", pipelines: ["microsoft_xdr"] }, ["defender", "sentinel"]],
    ["Kusto with ASIM gets Sentinel", { siem: "kusto", pipelines: ["sentinel_asim"] }, ["sentinel", "defender"]],
    ["Kusto with Azure Monitor gets Sentinel", { siem: "kusto", pipelines: ["azure_monitor"] }, ["sentinel", "defender"]],
    ["Cloudflare", { siem: "cloudflare" }, ["edge/cloudflare"]],
  ])("%s", (_, ctx, first) => {
    expect(relevantDocs(ctx, ALL).slice(0, first.length)).toEqual(first);
  });

  it.each<[string, string, string]>([
    ["a correlation", "title: x\ncorrelation:\n  type: event_count\n", "deeper/spraying"],
    ["base64offset", "detection:\n  s:\n    CommandLine|base64offset|contains: http\n", "deeper/encoded"],
    ["cidr", "detection:\n  s:\n    DestinationIp|cidr: 10.0.0.0/8\n", "deeper/egress"],
    ["a web log source", "logsource:\n  category: webserver\n", "edge/cloudflare"],
    ["an AWS log source", "logsource:\n  product: aws\n  service: cloudtrail\n", "sources"],
    ["OriginalFileName", "detection:\n  s:\n    OriginalFileName: whoami.exe\n", "deeper/renamed"],
    ["the Windows Security log", "logsource:\n  product: windows\n  service: security\n", "deeper/spraying"],
    ["a Linux log source", "logsource:\n  product: linux\n  category: process_creation\n", "loki"],
  ])("suggests a topic for %s", (_, rule, path) => {
    expect(relevantDocs({ siem: "splunk", rule }, ALL)).toContain(path);
  });

  it("does not send every CommandLine rule to the windash page", () => {
    expect(relevantDocs({ siem: "splunk", rule: "detection:\n  s:\n    CommandLine|contains: whoami\n" }, ALL)).not.toContain("deeper/windash");
  });

  it.each<[string, StudioContext, string]>([
    ["filters", { hasFilters: true }, "pipelines/filters"],
    ["pipelines", { hasPipelines: true }, "pipelines"],
  ])("suggests the page on %s in the workspace", (_, ctx, path) => {
    expect(relevantDocs(ctx, ALL)).toContain(path);
  });

  it("never repeats a page and keeps to the limit", () => {
    const picks = relevantDocs(
      { siem: "splunk", rule: "logsource:\n  category: webserver\ncorrelation:\n  type: x\n  s: {a|cidr: 1}\n", hasFilters: true, hasPipelines: true },
      ALL,
    );
    expect(picks).toHaveLength(5);
    expect(new Set(picks).size).toBe(picks.length);
  });

  it("falls back to the basics with nothing open", () => {
    expect(relevantDocs({}, ALL)).toEqual(["first-rule", "ci", "method"]);
  });

  it.each(["splunk", "esql", "kusto", "loki", "sqlite", "cloudflare", "athena", "unknown", undefined])(
    "only suggests pages that exist (%s)",
    (siem) => {
      const picks = relevantDocs({ siem, rule: "correlation:\n|cidr |base64 webserver", hasFilters: true }, LIVE);
      expect(picks.length).toBeGreaterThan(0);
      for (const p of picks) expect(live.has(p)).toBe(true);
    },
  );
});

describe("relevantDocs for a docs example", () => {
  it("leads with the page the workspace came from", () => {
    expect(relevantDocs({ siem: "splunk", origin: "deeper/dcsync#allow-named-accounts" }, ALL)[0]).toBe("deeper/dcsync");
  });
});
