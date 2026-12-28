import { describe, expect, it } from "bun:test";
import { readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { PLATFORMS, applicabilityOf, platformOf } from "../docsPlatforms";
import { PAGE_PLATFORMS } from "@/docs/pagePlatforms";

const ROOT = join(import.meta.dir, "../../docs/pages");
function* pages(dir: string): Generator<string> {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) yield* pages(join(dir, e.name));
    else if (e.name.endsWith(".md"))
      yield relative(ROOT, join(dir, e.name))
        .replace(/\.md$/, "")
        .replace(/(^|\/)index$/, "");
  }
}

/** Platform guides and log source guides show no header logos */
const GUIDES = new Set(PLATFORMS.map((p) => p.url.replace("/docs/", "")).concat("platforms", "rsigma"));
const isGuide = (path: string) => GUIDES.has(path) || path.startsWith("sources/");

describe("docs platforms", () => {
  it("folds query languages into their platform", () => {
    expect(platformOf("esql")?.id).toBe("elastic");
    expect(platformOf("eql")?.id).toBe("elastic");
    expect(platformOf("kusto@microsoft_xdr")?.id).toBe("defender");
    expect(platformOf("kusto@sentinel_asim")?.id).toBe("sentinel");
    expect(platformOf("kusto")?.id).toBe("sentinel");
    expect(platformOf("athena")?.id).toBe("datalake");
    expect(platformOf("carbon_black")).toBeUndefined();
  });

  it("has a judged entry for every page outside the platform guides, and none for a page that is gone", () => {
    const paths = [...pages(ROOT)].filter((p) => !isGuide(p)).sort();
    expect(Object.keys(PAGE_PLATFORMS).sort()).toEqual(paths);
  });

  it("names only known platforms, once each, with a reason", () => {
    const ids = new Set(PLATFORMS.map((p) => p.id));
    for (const [path, entry] of Object.entries(PAGE_PLATFORMS)) {
      if (!entry) continue;
      expect(entry.why.length, path).toBeGreaterThan(10);
      if (entry.platforms === "all") continue;
      expect(new Set(entry.platforms).size, path).toBe(entry.platforms.length);
      for (const id of entry.platforms) expect(ids.has(id), `${path}: ${id}`).toBe(true);
    }
  });

  it("keeps field mapping and collection off the EDR platforms, whose vendors fix the schema", () => {
    for (const path of ["data-quality/field-mapping", "data-quality/validation", "coverage/telemetry"]) {
      const ids = applicabilityOf(path)!.platforms.map((p) => p.id);
      for (const edr of ["defender", "crowdstrike", "sentinelone"]) expect(ids, path).not.toContain(edr);
    }
  });

  it("shows windash wherever Windows command lines are stored, Defender and CrowdStrike included", () => {
    const ids = applicabilityOf("deeper/windash")!.platforms.map((p) => p.id);
    expect(ids).toEqual(expect.arrayContaining(["splunk", "elastic", "sentinel", "defender", "secops", "crowdstrike", "sentinelone"]));
  });

  it("reads all as every SIEM, leaving out the edge firewall", () => {
    const a = applicabilityOf("filtering")!;
    expect(a.every).toBe(true);
    expect(a.platforms.map((p) => p.id)).not.toContain("cloudflare");
    expect(a.platforms).toHaveLength(PLATFORMS.length - 1);
  });
});
