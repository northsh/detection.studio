import { afterEach, beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { useSearchWorker } from "../useSearchWorker";
import { useSigmaRulesStore, type SigmaRule } from "@/stores/SigmaBrowserStore";

/** A stand-in Worker: records messages; the test answers them. */
class FakeWorker {
  static last: FakeWorker;
  posted: any[] = [];
  listeners = new Set<(e: MessageEvent) => void>();
  onmessage: ((e: MessageEvent) => void) | null = null;
  onerror: ((e: ErrorEvent) => void) | null = null;
  constructor() {
    FakeWorker.last = this;
  }
  postMessage(m: any) {
    this.posted.push(m);
  }
  addEventListener(_t: string, l: (e: MessageEvent) => void) {
    this.listeners.add(l);
  }
  removeEventListener(_t: string, l: (e: MessageEvent) => void) {
    this.listeners.delete(l);
  }
  terminate() {}
  emit(data: any) {
    const e = { data } as MessageEvent;
    this.onmessage?.(e);
    for (const l of Array.from(this.listeners)) l(e);
  }
  /** answer the n-th search request with results */
  answer(n: number, results: SigmaRule[]) {
    const req = this.posted.filter((m) => m.type === "search")[n];
    this.emit({ type: "result", id: req.id, results });
  }
  fail(n: number, error: string) {
    const req = this.posted.filter((m) => m.type === "search")[n];
    this.emit({ type: "error", id: req.id, error });
  }
}

const rule = (title: string) => ({ id: title, title }) as SigmaRule;
const settled = async <T>(p: Promise<T>) => {
  let state = "pending" as "pending" | "resolved" | "rejected";
  let value: unknown;
  p.then(
    (v) => ((state = "resolved"), (value = v)),
    (e) => ((state = "rejected"), (value = e)),
  );
  await new Promise((r) => setTimeout(r, 0));
  return { state, value };
};

beforeEach(() => {
  vi.stubGlobal("Worker", FakeWorker);
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.unstubAllGlobals());

async function readyWorker() {
  const sw = useSearchWorker();
  const init = sw.fetchAndInitialize("/index.json", () => {});
  FakeWorker.last.emit({ type: "ready" });
  await init;
  return sw;
}

describe("useSearchWorker answers each search with its own results", () => {
  it.each([
    ["in order", [0, 1]],
    ["out of order", [1, 0]],
  ])("two overlapping searches answered %s", async (_l, order) => {
    const sw = await readyWorker();
    const first = sw.search("ab");
    const second = sw.search("abc");
    const answers = [[rule("ab")], [rule("abc")]];
    for (const i of order) FakeWorker.last.answer(i, answers[i]);
    expect(await settled(first)).toEqual({ state: "resolved", value: [rule("ab")] });
    expect(await settled(second)).toEqual({ state: "resolved", value: [rule("abc")] });
    expect(sw.isSearching.value).toBe(false);
  });

  it("is still searching while a later search is unanswered", async () => {
    const sw = await readyWorker();
    sw.search("a");
    sw.search("ab");
    FakeWorker.last.answer(0, []);
    expect(sw.isSearching.value).toBe(true);
  });

  it.each(["Search index not initialized", "boom"])("rejects a search the worker fails (%s)", async (error) => {
    const sw = await readyWorker();
    const p = sw.search("x");
    FakeWorker.last.fail(0, error);
    const r = await settled(p);
    expect(r.state).toBe("rejected");
    expect(sw.isSearching.value).toBe(false);
    expect(sw.searchError.value).toBe(error);
  });

  it("rejects pending searches when the worker is terminated", async () => {
    const sw = await readyWorker();
    const p = sw.search("x");
    sw.terminateWorker();
    expect((await settled(p)).state).toBe("rejected");
  });

  it("rejects a search before the index is ready", async () => {
    const sw = useSearchWorker();
    expect((await settled(sw.search("x"))).state).toBe("rejected");
  });
});

describe("the rule browser shows results for the query in the box", () => {
  beforeEach(() => setActivePinia(createPinia()));

  async function readyStore() {
    const store = useSigmaRulesStore();
    const loading = store.fetchRules();
    FakeWorker.last.emit({ type: "rules-loaded", rules: [rule("ab"), rule("abc"), rule("zzz")] });
    FakeWorker.last.emit({ type: "ready" });
    await loading;
    return store;
  }

  it.each([
    ["newest answered last", [0, 1]],
    ["newest answered first", [1, 0]],
  ])("typing two queries, %s", async (_l, order) => {
    const store = await readyStore();
    const s1 = store.searchRules("ab");
    const s2 = store.searchRules("abc");
    const answers = [[rule("ab"), rule("abc")], [rule("abc")]];
    for (const i of order) FakeWorker.last.answer(i, answers[i]);
    await Promise.all([s1, s2]);
    expect(store.filteredRules.map((r) => r.title)).toEqual(["abc"]);
  });

  it("clearing the box drops a late answer", async () => {
    const store = await readyStore();
    const s1 = store.searchRules("ab");
    await store.searchRules("");
    FakeWorker.last.answer(0, [rule("ab")]);
    await s1;
    expect(store.searchResults).toEqual([]);
    expect(store.filteredRules).toHaveLength(3);
  });
});
