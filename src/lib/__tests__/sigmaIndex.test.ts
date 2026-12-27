import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { buildSigmaIndex } from "../plugins/sigmaIndex";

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
  // The committed import, so that a rule the browser could not list or open fails here
  it("lists Labs' rules after SigmaHQ's, and keeps the facts to SigmaHQ's", async () => {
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
});
