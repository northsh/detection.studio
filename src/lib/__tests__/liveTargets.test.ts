import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { blockKey, blockPlatforms, candidates, defaultTargets, missingPlatforms, pagePath, recordedTargets, unusable } from "@/docs/liveTargets";
import recorded from "@/docs/liveTargets.json";
import { ALL_PLATFORMS } from "@/docs/pagePlatforms";
import { extractLiveBlocks } from "@/lib/docsExamples";
import { PLATFORMS, platformOf } from "@/lib/docsPlatforms";

const ROOT = join(import.meta.dir, "../../docs/pages");
const blocks = (readdirSync(ROOT, { recursive: true }) as string[])
  .filter((f) => f.endsWith(".md"))
  .flatMap((f) => extractLiveBlocks(readFileSync(join(ROOT, f), "utf8")).map((block) => ({ path: pagePath(join(ROOT, f)), block })))
  .filter(({ block }) => block.defaulted);

const rule = (logsource: string) => ({ rule: `title: A\nlogsource:\n${logsource}\ndetection:\n  s:\n    a: b\n  condition: s\n`, pipelines: [], filters: [] });

describe("live block targets", () => {
  it("has a recorded conversion for every block that names no targets (run `bun run docs:targets`)", () => {
    expect(blocks.length).toBeGreaterThan(200);
    expect(blocks.filter(({ block }) => !recordedTargets(block)).map(({ path, block }) => `${path}: ${block.title}`)).toEqual([]);
  });

  it("records nothing for blocks that are gone (run `bun run docs:targets`)", () => {
    const keys = new Set(blocks.map(({ block }) => blockKey(block)));
    expect(Object.keys(recorded).filter((k) => !keys.has(k))).toEqual([]);
  });

  it("shows only platforms the page applies to, one spec each", () => {
    for (const { path, block } of blocks) {
      const ids = defaultTargets(path, block).map((s) => platformOf(s)?.id);
      expect(new Set(ids).size, path).toBe(ids.length);
      for (const id of ids) expect(blockPlatforms(path) as (string | undefined)[], path).toContain(id);
      expect(
        missingPlatforms(path, block).filter((id) => ids.includes(id)),
        path,
      ).toEqual([]);
    }
  });

  it("lists every platform in the header's order", () => {
    expect(ALL_PLATFORMS as string[]).toEqual(PLATFORMS.map((p) => p.id).filter((id) => id !== "cloudflare"));
  });

  it("picks the pipeline for the log source", () => {
    expect(candidates("elastic", rule("  product: windows\n  category: process_creation"))[0]).toBe("esql@ecs_windows");
    expect(candidates("elastic", rule("  product: linux\n  category: process_creation"))[0]).toBe("esql");
    expect(candidates("sentinel", rule("  product: windows\n  service: security"))[0]).toBe("kusto@azure_monitor");
    expect(candidates("sentinel", rule("  product: linux\n  category: process_creation"))).toEqual(["kusto@sentinel_asim"]);
    expect(candidates("loki", rule("  product: windows\n  service: security"))).toEqual([]);
    expect(candidates("loki", rule("  product: okta\n  service: okta"))).toEqual(["loki@loki_okta_system_log"]);
  });

  it("opens Microsoft's own logs in KQL", () => {
    const entra = blocks.find(({ block }) => block.title === "Device code sign-in to Entra ID")!;
    expect(defaultTargets(entra.path, entra.block)[0]).toBe("kusto");
  });

  it("rejects queries that convert but can't match", () => {
    expect(unusable("kusto@microsoft_xdr", String.raw`DeviceRegistryEvents | where RegistryKey endswith "\\CurrentVersion\\Run*"`)).toBeDefined();
    expect(unusable("kusto@microsoft_xdr", 'DeviceProcessEvents | where ProcessCommandLine contains "a*b"')).toBeUndefined();
    expect(unusable("kusto", `AuditLogs | where 'properties.message' =~ "Update policy"`)).toBeDefined();
    expect(unusable("kusto", 'AuditLogs | where OperationName =~ "Update policy"')).toBeUndefined();
    expect(unusable("athena", String.raw`SELECT * FROM t WHERE LOWER(Image) = 'c:\\windows\\a.exe'`)).toBeDefined();
    expect(unusable("athena", String.raw`SELECT * FROM t WHERE REGEXP_LIKE(CommandLine, ' -R \\d+')`)).toBeDefined();
    expect(unusable("athena", String.raw`SELECT * FROM t WHERE LOWER(Image) LIKE '%\\a.exe' ESCAPE '\' AND x = 'y'`)).toBeUndefined();
    expect(unusable("log_scale@crowdstrike_falcon", "EventID=4625")).toBeDefined();
    expect(unusable("secops@secops_udm", "() AND (type = 1)")).toBeDefined();
    expect(unusable("splunk", 'a="b"')).toBeUndefined();
  });

  it("changes a block's key with its rule, pipelines or filters", () => {
    const a = rule("  product: windows");
    const keys = [a, { ...a, rule: `${a.rule}# x` }, { ...a, pipelines: [{ yaml: "name: x" }] }, { ...a, filters: ["title: f"] }].map(blockKey);
    expect(new Set(keys).size).toBe(4);
  });
});
