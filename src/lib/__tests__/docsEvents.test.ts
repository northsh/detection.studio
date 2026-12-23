/**
 * Every live block's test events, graded with the rsigma WASM evaluator the
 * pages use: a block fails when an event with "_expect" matches when it
 * shouldn't, or misses when it should match. Blocks flagged `exercise` are
 * broken on purpose ("Before reading on, try to..."), so they must get at
 * least one event or run wrong; `tutorial` walkthroughs are evaluated but not graded.
 * A correlation rule's ```json replay runs go through the correlation engine too.
 */
import { beforeAll, describe, expect, it } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { correlate, evaluate, initSync } from "@/lib/rsigma-wasm/pkg/rsigma_wasm";
import { extractLiveBlocks } from "@/lib/docsExamples";
import { resolveRuleAttributes } from "@/lib/docsEngine";
import { parseTestEvents, wrongEvents } from "@/lib/docsGrading";
import { correlateEvents, parseReplay } from "@/lib/docsReplay";

const PAGES = fileURLToPath(new URL("../../docs/pages", import.meta.url));
const markdownFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? markdownFiles(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : [],
  );

/** Blocks known to be wrong, each with the reason, until the page is fixed (keep in the AGENTS.md backlog). */
const KNOWN_WRONG: Record<string, string> = {};

const cases = markdownFiles(PAGES).flatMap((file) => {
  const page = relative(PAGES, file).replace(/\.md$/, "");
  return extractLiveBlocks(readFileSync(file, "utf8")).flatMap((block, n) => {
    const tests = block.events ? parseTestEvents(block.events) : [];
    if (!tests.some((t) => t.expect !== undefined) && !block.replay) return [];
    return [{ name: `${page} #${n + 1}${block.section ? ` (${block.section.id})` : ""}`, block, tests }];
  });
});

beforeAll(() => {
  initSync({ module: readFileSync(fileURLToPath(new URL("../rsigma-wasm/pkg/rsigma_wasm_bg.wasm", import.meta.url))) });
});

describe("docs test events", () => {
  it("finds the pages' graded blocks", () => {
    expect(cases.length).toBeGreaterThan(100);
  });

  it("replays runs through every correlation rule, one that alerts and one that stays quiet", () => {
    const missing = markdownFiles(PAGES).flatMap((file) =>
      extractLiveBlocks(readFileSync(file, "utf8")).flatMap((block, n) => {
        if (!/^correlation:/m.test(block.rule)) return [];
        const runs = parseReplay(block.replay);
        return runs.some((r) => r.alert) && runs.some((r) => !r.alert) ? [] : [`${relative(PAGES, file)} #${n + 1}`];
      }),
    );
    expect(missing).toEqual([]);
  });

  const known = (name: string) => Object.keys(KNOWN_WRONG).some((k) => name.startsWith(k + " ") || name === k);
  for (const c of cases.filter((c) => known(c.name))) it.todo(`${c.name} (known wrong)`);

  it.each(cases.filter((c) => !known(c.name)).map((c) => [c.name, c] as const))("%s", async (_name, { block, tests }) => {
    // As on the page: pipelines for every target apply to the events, one SIEM's pipelines don't
    const pipelines = block.pipelines.filter((p) => !p.target).map((p) => resolveRuleAttributes(p.yaml, block.rule));
    const filters = JSON.stringify(block.filters.filter((f) => f.trim()));
    const result = JSON.parse(evaluate(block.rule, JSON.stringify(tests.map((t) => t.event)), JSON.stringify(pipelines), filters)) as {
      matches?: { index: number }[];
      error?: string;
    };
    const wrong = wrongEvents(tests, new Set((result.matches ?? []).map((m) => m.index)));
    expect(result.error ?? null).toBeNull();
    const wrongRuns: string[] = [];
    for (const run of parseReplay(block.replay)) {
      const outcome = await correlateEvents(block.rule, run.events, (rows) =>
        JSON.parse(correlate(block.rule, JSON.stringify(rows), JSON.stringify(pipelines), filters, "")),
      );
      expect(outcome.error ?? null).toBeNull();
      if (outcome.correlations.length > 0 !== run.alert) wrongRuns.push(`${run.note} (should ${run.alert ? "alert" : "stay quiet"})`);
    }
    if (block.tutorial) return;
    if (block.exercise) expect(block.asks, "an exercise whose section never asks the reader to fix it (no 'Before reading on' or TASK)").toBe(true);
    if (block.exercise) expect(wrong.length + wrongRuns.length, "an exercise the rule already passes: drop the exercise flag or the prompt").toBeGreaterThan(0);
    else expect([wrong, wrongRuns]).toEqual([[], []]);
  });
});
