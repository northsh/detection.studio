import { describe, expect, it, vi } from "bun:test";
import { keepPython, offlineProblem } from "@/lib/offline";

const WHEEL = "https://files.pythonhosted.org/packages/aa/bb/x-1.0-py3-none-any.whl";
const INDEX = "https://pypi.org/simple/x/";
const pyodide = (v: string) => `https://cdn.jsdelivr.net/pyodide/v${v}/full/pyodide.asm.wasm`;

function memoryCache(urls: string[] = []) {
  const urlsIn = new Set(urls);
  return {
    urls: urlsIn,
    match: async (u: any) => (urlsIn.has(u) ? new Response("") : undefined),
    put: async (u: any) => void urlsIn.add(u),
    keys: async () => [...urlsIn].map((url) => ({ url }) as Request),
    delete: async (u: any) => urlsIn.delete(u),
  };
}

describe("keepPython", () => {
  it("stores Python's files, indexes last, and drops the last Pyodide release", async () => {
    const cache = memoryCache([pyodide("313.0.0"), "https://files.pythonhosted.org/packages/old.whl"]);
    const load = vi.fn(async () => new Response("x"));
    await keepPython([pyodide("314.0.8"), INDEX, WHEEL, WHEEL, "https://detection.studio/assets/worker-1.js"], cache, load as any);
    expect(load.mock.calls.map((c: any[]) => c[0])).toEqual([pyodide("314.0.8"), WHEEL, INDEX]);
    expect([...cache.urls]).toEqual(["https://files.pythonhosted.org/packages/old.whl", pyodide("314.0.8"), WHEEL, INDEX]);
  });

  it("fails on a file that does not load, so its target does not count as stored", async () => {
    const load = async () => new Response("", { status: 404 });
    await expect(keepPython([`${WHEEL}?2`], memoryCache(), load as any)).rejects.toThrow("did not load (404)");
  });
});

describe("offlineProblem", () => {
  const message = "Splunk is not on this computer yet and did not download. Check the connection.";
  const metadata = "ValueError: Can't fetch metadata for 'pysigma-backend-splunk'. Please make sure you have entered a correct package name";

  it("explains a target that did not download", () => {
    // On a network without internet the browser still reports a connection
    expect(offlineProblem("splunk", [], metadata)).toBe(message);
    expect(offlineProblem("splunk", [], "Failed to fetch dynamically imported module: https://cdn.jsdelivr.net/x")).toBe(message);
    try {
      vi.stubGlobal("navigator", { onLine: false });
      expect(offlineProblem("splunk", [], "anything")).toBe(message);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("leaves a rule's own errors alone", () => {
    expect(offlineProblem("splunk", ["splunk"], metadata)).toBeUndefined();
    expect(offlineProblem("splunk", [], "SigmaConditionError: no condition")).toBeUndefined();
  });
});
