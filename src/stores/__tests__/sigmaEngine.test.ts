import { beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

vi.spyOn(console, "warn").mockImplementation(() => {});

beforeEach(() => setActivePinia(createPinia()));

describe("workspaces share one converter and one evaluator", () => {
  it("starts no worker for a store that is only read, and at most one of each for all that are shown", () => {
    const started = vi.fn();
    vi.stubGlobal(
      "Worker",
      class {
        constructor(url: URL | string) {
          started(String(url));
        }
        addEventListener() {}
        removeEventListener() {}
        postMessage() {}
        terminate() {}
      },
    );
    try {
      const ws = useWorkspaceStore();
      const all = ["A", "B", "C"].map((name) => ws.newWorkspace(name, "free"));
      // The workspace menu reads every workspace's SIEM for its icon
      expect(all.map((w) => w.sigmaStore().selected_siem)).toEqual(["splunk", "splunk", "splunk"]);
      expect(started).not.toHaveBeenCalled();

      all.forEach((w) => w.sigmaStore().start());
      const urls = started.mock.calls.map(([url]) => url as string);
      expect(new Set(urls).size).toBe(urls.length);
      expect(urls.length).toBeLessThanOrEqual(2);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
