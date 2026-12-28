/**
 * Records which platforms can convert each live block that names no targets
 * (src/docs/liveTargets.ts). Runs the site's own pySigma package, so the
 * result is what a reader's browser would produce.
 *
 *   bun run docs:targets          convert the blocks that have no entry yet
 *   bun run docs:targets --all    convert every block again, after a backend upgrade
 *   bun run docs:targets --check  convert every live block, those that name targets too, and fail when a
 *                                 result differs from the recorded one, or when the SQLite query finds
 *                                 other events than the page says (docs-sql.ts). For CI
 */
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PyodideSigmaEngine } from "@northsh/pysigma-node/core";
import { DEFAULT_TARGETS } from "@northsh/pysigma-node/targets";
import { blockKey, candidates, pagePath, unusable, type RecordedTargets } from "../src/docs/liveTargets";
import { ALL_PLATFORMS, type PlatformId } from "../src/docs/pagePlatforms";
import { parseTarget } from "../src/lib/docsTarget";
import { extractLiveBlocks, type LiveBlock } from "../src/lib/docsExamples";
import { openSql } from "./docs-sql";

const ROOT = join(import.meta.dir, "../src/docs");
const FILE = join(ROOT, "liveTargets.json");
const PLATFORMS: PlatformId[] = [...ALL_PLATFORMS, "cloudflare"];

const check = process.argv.includes("--check");
const all = check || process.argv.includes("--all");
const before = JSON.parse(readFileSync(FILE, "utf8")) as Record<string, RecordedTargets>;
const entries: Record<string, RecordedTargets> = {};
const todo = new Map<string, { block: LiveBlock; page: string }>();
/** Blocks whose fence names its targets. Only --check converts them */
const named: { block: LiveBlock; page: string }[] = [];

for (const file of readdirSync(join(ROOT, "pages"), { recursive: true }) as string[]) {
  if (!file.endsWith(".md")) continue;
  const full = join(ROOT, "pages", file);
  for (const block of extractLiveBlocks(readFileSync(full, "utf8"))) {
    if (!block.defaulted) {
      if (check) named.push({ block, page: pagePath(full) });
      continue;
    }
    const key = blockKey(block);
    if (before[key] && !all) entries[key] = before[key];
    else todo.set(key, { block, page: pagePath(full) });
  }
}

const problems: string[] = [];
let graded = 0;
const stackOf = (spec: string) => DEFAULT_TARGETS.find((t) => t.id === spec.split("@")[0])?.stack ?? "default";
if (todo.size) {
  const engine = new PyodideSigmaEngine();
  const gradeSql = check ? await openSql() : undefined;
  // Every conversion of one stack before the next: switching reinstalls pySigma
  const results = new Map<string, boolean>();
  const jobs = [
    ...[...todo].flatMap(([key, { block }]) => PLATFORMS.flatMap((id) => candidates(id, block).map((spec) => ({ key, block, spec })))),
    ...named.flatMap(({ block, page }, i) => block.targets.map((spec) => ({ key: `named ${i}`, block, spec, page }))),
    // Correlations that show other platforms are still counted by a database
    ...named.flatMap(({ block, page }, i) =>
      /^correlation:/m.test(block.rule) && !block.targets.includes("sqlite") ? [{ key: `named ${i}`, block, spec: "sqlite", page, extra: true }] : [],
    ),
  ] as { key: string; block: LiveBlock; spec: string; page?: string; extra?: boolean }[];
  jobs.sort((a, b) => stackOf(a.spec).localeCompare(stackOf(b.spec)) || a.spec.localeCompare(b.spec));
  for (const { key, block, spec, page, extra } of jobs) {
    const { target, pipelines } = parseTarget(spec);
    const { result, success, error } = await engine.convert({
      rule: block.rule,
      target,
      pipelines,
      pipelineYmls: block.pipelines.filter((p) => !p.target || p.target === spec || p.target === target).map((p) => p.yaml),
      filterYml: block.filters.join("\n---\n"),
    });
    results.set(`${key} ${spec}`, success && !unusable(spec, String(result ?? "")));
    if (gradeSql && success && target === "sqlite") {
      const at = page ?? todo.get(key)!.page;
      try {
        const queries = Array.isArray(result) ? (result as string[]) : [String(result)];
        const wrong = gradeSql(block, queries);
        if (wrong) graded++;
        for (const w of wrong ?? []) problems.push(`${at}: "${block.title}" in SQLite ${w}`);
      } catch (e) {
        problems.push(`${at}: "${block.title}" in SQLite: ${(e as Error).message}`);
      }
    }
    if (extra || page === undefined || success !== block.fails.includes(spec)) continue;
    const reason = String(error ?? "")
      .trim()
      .split("\n")
      .pop()!;
    problems.push(
      success
        ? `${page}: "${block.title}" converts for ${spec} now: drop it from the fence's fails="..." and check the text`
        : `${page}: "${block.title}" names ${spec}, which can't convert it: ${reason.slice(0, 200)}`,
    );
  }
  for (const [key, { block, page }] of todo) {
    const entry: RecordedTargets = {};
    for (const id of PLATFORMS) {
      const spec = candidates(id, block).find((s) => results.get(`${key} ${s}`));
      if (spec) entry[id] = spec;
    }
    entries[key] = entry;
    if (check) {
      for (const id of PLATFORMS)
        if (before[key]?.[id] !== entry[id])
          problems.push(`${page}: "${block.title}" on ${id}: recorded ${before[key]?.[id] ?? "nothing"}, now ${entry[id] ?? "nothing"}`);
      continue;
    }
    console.log(`${page}: ${block.title}: ${Object.values(entry).join(", ") || "nothing converts it"}`);
  }
}

if (check) {
  for (const p of problems) console.log(process.env.GITHUB_ACTIONS ? `::error title=Docs rule conversion::${p}` : p);
  console.log(`${todo.size + named.length} live blocks converted, ${graded} run in SQLite, ${problems.length} problems`);
  if (problems.length) console.log("After a backend upgrade, run `bun run docs:targets --all` and review the difference.");
  process.exit(problems.length ? 1 : 0);
}

const sorted = Object.keys(entries).sort();
// One line per block, so that two branches adding blocks merge cleanly
writeFileSync(
  FILE,
  sorted.length
    ? `{\n${sorted
        .map(
          (k) =>
            `  "${k}": ${JSON.stringify(entries[k])
              .replace(/([:,{])"/g, '$1 "')
              .replace(/}$/, " }")}`,
        )
        .join(",\n")}\n}\n`
    : "{}\n",
);
console.log(`${todo.size} converted, ${sorted.length} recorded`);
process.exit(0);
