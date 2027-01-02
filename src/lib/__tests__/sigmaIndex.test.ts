import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { buildSigmaIndex } from "../plugins/sigmaIndex";
import { RULE_SOURCES } from "../ruleSources";

const yaml = (title: string, id: string) =>
  `title: ${title}\nid: ${id}\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: ${title}.exe\n  condition: selection\n`;
let repo: string;
beforeAll(async () => {
  repo = await mkdtemp(path.join(tmpdir(), "sigma-"));
  await mkdir(path.join(repo, "rules/windows"), { recursive: true });
  await writeFile(path.join(repo, "rules/windows/a.yml"), yaml("theirs", "00000000-0000-0000-0000-000000000001"));
});
afterAll(() => rm(repo, { recursive: true }));

describe("buildSigmaIndex", () => {
  // The fetched public copy (scripts/fetch-labs-rules.py), when this checkout has one
  it("lists Labs' rules after SigmaHQ's, and keeps the facts to SigmaHQ's", async () => {
    if (!existsSync(path.resolve("public/labs-rules"))) return;
    const { rules, facts } = await buildSigmaIndex(repo);
    const [theirs, ...labs] = rules as any[];
    expect(theirs).toMatchObject({ title: "theirs", path: "rules/windows/a.yml" });
    expect(theirs.source).toBeUndefined();
    expect(facts.rules).toHaveLength(1);

    expect(labs.length).toBeGreaterThan(900);
    expect(new Set(labs.map((r) => r.id)).size).toBe(labs.length);
    expect(labs.filter((r) => r.source !== "labs" || r.status !== "experimental" || !r.title || !r.level || !/^labs-rules\/.+\.yml$/.test(r.path))).toEqual([]);
    expect(labs.filter((r) => r.fired).length).toBeGreaterThan(400);
    // A recorded attack that set a rule off is linked from it
    expect(labs.filter((r) => r.labs?.length).length).toBeGreaterThan(100);
  });

  it("adds the other publishers' rules, without those that SigmaHQ has too", async () => {
    const nebulock = RULE_SOURCES.find((s) => s.id === "nebulock")!;
    const dir = path.join(repo, "sources");
    const root = path.join(dir, `nebulock-${nebulock.ref.slice(0, 12)}`);
    await mkdir(path.join(root, "rules"), { recursive: true });
    const rule = (title: string, n: number) => yaml(title, `00000000-0000-0000-0000-00000000000${n}`);
    await writeFile(path.join(root, "rules/same-id.yml"), rule("renamed", 1));
    await writeFile(path.join(root, "rules/same-title.yml"), rule("Theirs", 2));
    await writeFile(path.join(root, "rules/new.yml"), `${rule("new", 3)}level: High\ntags: [attack.Lateral_Movement]\nregression_tests_path: x\n`);
    await writeFile(path.join(root, "rules/broken.yml"), "title: [");
    // The correlation is the rule to list, with the log of the rule it counts
    await writeFile(path.join(root, "rules/burst.yml"), `${rule("base", 4)}---\ntitle: burst\nid: b\ncorrelation:\n  type: event_count\n`);

    const { rules, facts } = await buildSigmaIndex(repo, path.join(repo, "none"), dir);
    expect(facts.rules).toHaveLength(1);
    expect(rules.slice(1)).toMatchObject([
      { title: "burst", source: "nebulock", path: "nebulock/rules/burst.yml", logsource: { product: "windows" } },
      { title: "new", source: "nebulock", level: "high", tags: ["attack.lateral-movement"] },
    ]);
    expect(rules).toHaveLength(3);
    // Test events are read from SigmaHQ's repository, which does not have theirs
    expect(rules[2].regression_tests_path).toBeUndefined();
  });
});
