import { afterEach, beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { nextTick } from "vue";

type Call = { rule: string; events: string; pipelines: string[]; resolve: (v: unknown) => void };
const calls: Call[] = [];

// A controllable rsigma evaluator: every evaluation waits until the test
// answers it, so answers can arrive in any order.
vi.mock("@/lib/rsigma-wasm/rsigmaEvaluator", () => ({
  RsigmaEvaluator: class {
    addReadinessListener(l: (ready: boolean) => void) {
      l(true);
      return () => {};
    }
    evaluate(rule: string, events: string, pipelines: string[] = []) {
      return new Promise((resolve) => calls.push({ rule, events, pipelines, resolve }));
    }
    dispose() {}
  },
}));

const { useWorkspaceStore } = await import("@/stores/WorkspaceStore");

vi.spyOn(console, "warn").mockImplementation(() => {});

const result = (title: string, error?: string) => ({
  matches: [{ event: {}, index: 0, matched_rules: [{ rule_title: title }] }],
  stats: { totalMatches: 1, totalRecords: 1 },
  fieldAnalysis: { ruleFields: [], dataFields: [], missingFields: [] },
  error,
});

beforeEach(() => {
  setActivePinia(createPinia());
  calls.length = 0;
  vi.useFakeTimers();
});
afterEach(() => vi.useRealTimers());

async function setup() {
  const ws = useWorkspaceStore();
  const w = ws.newWorkspace("W", "free");
  const sigma = w.sigmaStore();
  sigma.start();
  const fs = w.fileStore();
  w.dataStore().setCurrentDataFrame('{"a": 1}');
  const ruleId = fs.addFile({ name: "r", content: "title: first", type: "sigma" });
  await nextTick();
  await vi.advanceTimersByTimeAsync(400);
  return { sigma, fs, ruleId };
}

describe("rsigma evaluation results are for the current input", () => {
  it.each([
    ["newer answered first", [1, 0]],
    ["older answered first", [0, 1]],
  ])("two edits, %s", async (_label, order) => {
    const { sigma, fs, ruleId } = await setup();
    expect(calls).toHaveLength(1);
    fs.updateFile(ruleId, "title: second");
    await nextTick();
    await vi.advanceTimersByTimeAsync(400);
    expect(calls.map((c) => c.rule)).toEqual(["title: first", "title: second"]);

    const titles = ["first", "second"];
    for (const i of order) {
      calls[i].resolve(result(titles[i]));
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(sigma.search_results?.matches[0].matched_rules[0].rule_title).toBe("second");
    expect(sigma.is_searching).toBe(false);
  });

  it("stays searching while the newest evaluation is pending", async () => {
    const { sigma, fs, ruleId } = await setup();
    fs.updateFile(ruleId, "title: second");
    await nextTick();
    await vi.advanceTimersByTimeAsync(400);
    calls[0].resolve(result("first"));
    await vi.advanceTimersByTimeAsync(0);
    expect(sigma.is_searching).toBe(true);
    expect(sigma.search_results).toBeNull();
  });

  it.each([
    ["the rule is cleared", (fs: any, id: string) => fs.updateFile(id, "")],
    ["the rule is deleted", (fs: any, id: string) => fs.deleteFile(id)],
  ])("a pending evaluation is dropped when %s", async (_label, change) => {
    const { sigma, fs, ruleId } = await setup();
    change(fs, ruleId);
    await nextTick();
    await vi.advanceTimersByTimeAsync(400);
    calls[0].resolve(result("first"));
    await vi.advanceTimersByTimeAsync(0);
    expect(sigma.search_results).toBeNull();
    expect(sigma.is_searching).toBe(false);
  });

  it("a stale error does not replace the current error state", async () => {
    const { sigma, fs, ruleId } = await setup();
    fs.updateFile(ruleId, "title: second");
    await nextTick();
    await vi.advanceTimersByTimeAsync(400);
    calls[1].resolve(result("second"));
    await vi.advanceTimersByTimeAsync(0);
    calls[0].resolve(result("first", "old parse error"));
    await vi.advanceTimersByTimeAsync(0);
    expect(sigma.search_error).toBe("");
  });
});
