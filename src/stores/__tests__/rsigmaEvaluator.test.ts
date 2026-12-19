import { afterEach, beforeEach, describe, expect, it, vi } from "bun:test";
import { RsigmaEvaluator } from "@/lib/rsigma-wasm/rsigmaEvaluator";

class FakeWorker {
  static last: FakeWorker;
  posted: any[] = [];
  onmessage: ((e: MessageEvent) => void) | null = null;
  onerror: ((e: any) => void) | null = null;
  terminated = false;
  constructor() {
    FakeWorker.last = this;
  }
  postMessage(m: any) {
    this.posted.push(m);
  }
  terminate() {
    this.terminated = true;
  }
  emit(data: any) {
    this.onmessage?.({ data } as MessageEvent);
  }
}

const settled = async <T>(p: Promise<T>) => {
  let out: { state: string; value?: any } = { state: "pending" };
  p.then(
    (value) => (out = { state: "resolved", value }),
    (value) => (out = { state: "rejected", value }),
  );
  await new Promise((r) => setTimeout(r, 0));
  return out;
};

beforeEach(() => {
  vi.stubGlobal("Worker", FakeWorker);
  // Tests run outside a browser, which the evaluator treats as SSR (no worker)
  vi.stubEnv("SSR", false);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("RsigmaEvaluator", () => {
  it.each([
    ["result", { type: "result", data: { matches: [1], stats: { total_matches: 1, total_records: 2 } } }, undefined, 1],
    ["error", { type: "error", error: "bad rule" }, "bad rule", 0],
    ["result carrying an error", { type: "result", data: { error: "bad pipeline" } }, "bad pipeline", 0],
  ])("answers a %s", async (_l, msg, error, totalMatches) => {
    const ev = new RsigmaEvaluator();
    FakeWorker.last.emit({ type: "ready" });
    const p = ev.evaluate("r", "e");
    FakeWorker.last.emit({ ...msg, id: FakeWorker.last.posted[0].id });
    const r = await settled(p);
    expect(r.state).toBe("resolved");
    expect(r.value.error).toBe(error);
    expect(r.value.stats.totalMatches).toBe(totalMatches);
  });

  it("matches answers to requests by id", async () => {
    const ev = new RsigmaEvaluator();
    const a = ev.evaluate("a", "e");
    const b = ev.evaluate("b", "e");
    const [ia, ib] = FakeWorker.last.posted.map((m) => m.id);
    FakeWorker.last.emit({ type: "error", id: ib, error: "B" });
    FakeWorker.last.emit({ type: "error", id: ia, error: "A" });
    expect((await settled(a)).value.error).toBe("A");
    expect((await settled(b)).value.error).toBe("B");
  });

  describe("when the engine cannot start", () => {
    const failures: [string, () => void][] = [
      ["the WASM module fails to initialise", () => FakeWorker.last.emit({ type: "error", id: -1, error: "Failed to initialize rsigma WASM: x" })],
      ["the worker script fails", () => FakeWorker.last.onerror?.({ message: "script error" })],
    ];

    it.each(failures)("settles readiness listeners when %s", (_l, fail) => {
      const ev = new RsigmaEvaluator();
      const listener = vi.fn();
      ev.addReadinessListener(listener);
      fail();
      expect(listener).toHaveBeenCalled();
    });

    it.each(failures)("answers pending evaluations with an error when %s", async (_l, fail) => {
      const ev = new RsigmaEvaluator();
      const p = ev.evaluate("r", "e");
      fail();
      const r = await settled(p);
      expect(r.state).toBe("resolved");
      expect(r.value.error).toBeTruthy();
    });

    it.each(failures)("answers later evaluations with the error when %s", async (_l, fail) => {
      const ev = new RsigmaEvaluator();
      fail();
      const r = await settled(ev.evaluate("r", "e"));
      expect(r.state).toBe("resolved");
      expect(r.value.error).toBeTruthy();
    });
  });

  it("rejects pending evaluations when disposed", async () => {
    const ev = new RsigmaEvaluator();
    const p = ev.evaluate("r", "e");
    ev.dispose();
    expect((await settled(p)).state).toBe("rejected");
    expect(FakeWorker.last.terminated).toBe(true);
  });
});
