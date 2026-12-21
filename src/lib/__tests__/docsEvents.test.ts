/**
 * Every live block's test events, graded with the rsigma WASM evaluator the
 * pages use: a block fails when an event with "_expect" matches when it
 * shouldn't, or misses when it should match. Blocks flagged `exercise` are
 * broken on purpose ("Before reading on, try to..."), so they must get at
 * least one event wrong; `tutorial` walkthroughs are evaluated but not graded.
 */
import { beforeAll, describe, expect, it } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluate, initSync } from "@/lib/rsigma-wasm/pkg/rsigma_wasm";
import { extractLiveBlocks } from "@/lib/docsExamples";
import { resolveRuleAttributes } from "@/lib/docsEngine";
import { parseTestEvents, wrongEvents } from "@/lib/docsGrading";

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
    if (!block.events) return [];
    const tests = parseTestEvents(block.events);
    if (!tests.some((t) => t.expect !== undefined)) return [];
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

  const known = (name: string) => Object.keys(KNOWN_WRONG).some((k) => name.startsWith(k + " ") || name === k);
  for (const c of cases.filter((c) => known(c.name))) it.todo(`${c.name} (known wrong)`);

  it.each(cases.filter((c) => !known(c.name)).map((c) => [c.name, c] as const))("%s", (_name, { block, tests }) => {
    // As on the page: pipelines for every target apply to the events, one SIEM's pipelines don't
    const pipelines = block.pipelines.filter((p) => !p.target).map((p) => resolveRuleAttributes(p.yaml, block.rule));
    const result = JSON.parse(
      evaluate(block.rule, JSON.stringify(tests.map((t) => t.event)), JSON.stringify(pipelines), JSON.stringify(block.filters.filter((f) => f.trim()))),
    ) as { matches?: { index: number }[]; error?: string };
    const wrong = wrongEvents(tests, new Set((result.matches ?? []).map((m) => m.index)));
    expect(result.error ?? null).toBeNull();
    if (block.tutorial) return;
    if (block.exercise) expect(block.asks, "an exercise whose section never asks the reader to fix it (no 'Before reading on' or TASK)").toBe(true);
    if (block.exercise) expect(wrong.length, "an exercise the rule already passes: drop the exercise flag or the prompt").toBeGreaterThan(0);
    else expect(wrong).toEqual([]);
  });
});
