import { beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { nextTick } from "vue";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { useWorkspaceSharingStore } from "@/stores/ShareStore";
import { createFileStore } from "@/stores/CreateFileStore";
import { createSigmaStore } from "@/stores/CreateSigmaStore";
import type { FileType } from "@/types/types";

// The stores register lifecycle hooks; outside a component Vue only warns.
vi.spyOn(console, "warn").mockImplementation(() => {});

const pipeline = (name: string) => `name: ${name}\ntransformations: []\n`;

beforeEach(() => setActivePinia(createPinia()));

describe("a workspace's Sigma store uses that workspace's files", () => {
  it.each([
    ["A is current", 0],
    ["B is current", 1],
  ])("pipeline_files of each workspace when %s", (_label, current) => {
    const ws = useWorkspaceStore();
    const a = ws.newWorkspace("A", "free");
    const b = ws.newWorkspace("B", "free");
    a.fileStore().addFile({ name: "a_pipeline", content: pipeline("a"), type: "pipeline" });
    b.fileStore().addFile({ name: "b_pipeline", content: pipeline("b"), type: "pipeline" });
    ws.setCurrentWorkspace([a, b][current]);

    expect(a.sigmaStore().pipeline_files.map((f) => f.name)).toEqual(["a_pipeline"]);
    expect(b.sigmaStore().pipeline_files.map((f) => f.name)).toEqual(["b_pipeline"]);
  });

  it.each<[FileType, boolean]>([
    ["sigma", true],
    ["correlation", true],
    ["pipeline", false],
    ["filter", false],
  ])("opening a %s file in a store created while another workspace was current", async (type, tracked) => {
    const ws = useWorkspaceStore();
    const a = ws.newWorkspace("A", "free");
    const b = ws.newWorkspace("B", "free");
    // B's Sigma store is created while A is current (as when a shared link
    // is imported, or a persisted workspace is restored).
    ws.setCurrentWorkspace(a);
    const sigmaB = b.sigmaStore();
    ws.setCurrentWorkspace(b);

    const id = b.fileStore().addFile({ name: "f", content: "title: x", type });
    await nextTick();

    expect(sigmaB.active_sigma_rule_file_id === id).toBe(tracked);
  });

  it("an imported workspace follows its own active rule", async () => {
    const ws = useWorkspaceStore();
    const a = ws.newWorkspace("A", "free");
    const ruleA = a.fileStore().addFile({ name: "rule_a", content: "title: a", type: "sigma" });
    await nextTick();
    expect(a.sigmaStore().active_sigma_rule_file_id).toBe(ruleA);

    const share = useWorkspaceSharingStore();
    const imported = share.deserializeWorkspace(share.serializeWorkspace(a));
    ws.availableWorkspaces.push(imported);
    ws.setCurrentWorkspace(imported);

    const fresh = imported.fileStore().addFile({ name: "rule_b", content: "title: b", type: "sigma" });
    await nextTick();
    expect(imported.sigmaStore().active_sigma_rule_file_id).toBe(fresh);
    // and workspace A is untouched
    expect(a.sigmaStore().active_sigma_rule_file_id).toBe(ruleA);
  });
});

describe("SigmaHQ validation data lands with the rule it was fetched for", () => {
  const regressionRule = (id: string) => `title: R ${id}\nid: ${id}\nregression_tests_path: regression_data/rules/x/${id}/info.yml\n`;

  /** fetch that answers only when released */
  function deferredFetch() {
    const releases: (() => void)[] = [];
    const fetchMock = vi.fn((url: string) => {
      const body = url.endsWith("info.yml") ? "regression_tests_info:\n  - name: Positive\n    match_count: 1\n    provider: P\n" : '{"CommandLine": "x"}';
      return new Promise((resolve) => {
        releases.push(() => resolve({ ok: true, status: 200, text: async () => body }));
      });
    });
    const releaseAll = async () => {
      // the info.yml and the JSON are fetched one after the other
      for (let i = 0; i < 4; i++) {
        releases.splice(0).forEach((r) => r());
        await vi.runAllTimersAsync();
      }
    };
    return { fetchMock, releaseAll };
  }

  it.each([
    ["the rule stays open", "stay", true, false],
    ["the user switches workspace", "switch-workspace", true, false],
    ["the user opens a rule without regression data", "other-rule", false, false],
    ["the user deletes the rule", "delete", false, false],
  ])("when %s during the fetch", async (_label, action, loadsIntoA, loadsIntoB) => {
    vi.useFakeTimers();
    const { fetchMock, releaseAll } = deferredFetch();
    vi.stubGlobal("fetch", fetchMock);
    try {
      const ws = useWorkspaceStore();
      const a = ws.newWorkspace("A", "free");
      const b = ws.newWorkspace("B", "free");
      ws.setCurrentWorkspace(a);
      const sigmaA = a.sigmaStore();
      const ruleId = a.fileStore().addFile({ name: "r", content: regressionRule("abc"), type: "sigma" });
      await nextTick();
      expect(sigmaA.active_sigma_rule_file_id).toBe(ruleId);
      await vi.advanceTimersByTimeAsync(600); // debounce
      expect(fetchMock).toHaveBeenCalled();

      if (action === "switch-workspace") ws.setCurrentWorkspace(b);
      if (action === "other-rule") a.fileStore().addFile({ name: "plain", content: "title: plain\n", type: "sigma" });
      if (action === "delete") a.fileStore().deleteFile(ruleId);
      await nextTick();

      await releaseAll();

      expect(a.dataStore().validation_metadata?.ruleId === "abc").toBe(loadsIntoA);
      expect(!!b.dataStore().current_data_frame).toBe(loadsIntoB);
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });

  it.each([
    ["the network failed", () => Promise.reject(new TypeError("Failed to fetch")), 2],
    ["SigmaHQ has no such file", () => Promise.resolve({ ok: false, status: 404 }), 1],
  ])("after %s, the next edit asks again only if that can help", async (_label, answer, requests) => {
    vi.useFakeTimers();
    const fetchMock = vi.fn(answer);
    vi.stubGlobal("fetch", fetchMock);
    try {
      const w = useWorkspaceStore().newWorkspace("A", "free");
      w.sigmaStore();
      const id = w.fileStore().addFile({ name: "r", content: regressionRule("abc"), type: "sigma" });
      await nextTick();
      await vi.advanceTimersByTimeAsync(600);
      w.fileStore().updateFile(id, `${regressionRule("abc")}status: test\n`);
      await nextTick();
      await vi.advanceTimersByTimeAsync(600);
      expect(fetchMock).toHaveBeenCalledTimes(requests);
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });

  it("leaves events that came with the rule alone", async () => {
    vi.useFakeTimers();
    const { fetchMock, releaseAll } = deferredFetch();
    vi.stubGlobal("fetch", fetchMock);
    try {
      const ws = useWorkspaceStore();
      const files = [{ name: "r", content: regressionRule("abc"), type: "sigma" as const }];
      const opened = ws.workspaceFromExample({ name: "R", siem: "splunk", pipelines: [], files, events: '{"EventID":1}', origin: "labs/T1010-1/r" });
      opened.sigmaStore();
      await vi.advanceTimersByTimeAsync(600);
      await releaseAll();
      expect(opened.dataStore().current_data_frame).toBe('{"EventID":1}');
      expect(opened.dataStore().validation_metadata).toBeNull();
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });
});

it("follows a rule that was opened before the store started", () => {
  const id = createFileStore("phone")().addFile({ name: "imported", content: "title: a", type: "sigma" });
  expect(createSigmaStore("phone")().active_sigma_rule_file_id).toBe(id);
});
