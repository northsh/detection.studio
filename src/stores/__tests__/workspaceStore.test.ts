import { beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, getActivePinia, setActivePinia } from "pinia";
import { deserializeWorkspaceState, useWorkspaceStore } from "@/stores/WorkspaceStore";
import { useSettingsStore } from "@/stores/SettingsStore";

vi.spyOn(console, "warn").mockImplementation(() => {});

beforeEach(() => setActivePinia(createPinia()));

function three() {
  const ws = useWorkspaceStore();
  const ids = ["A", "B", "C"].map((n) => ws.newWorkspace(n, "free").id);
  return { ws, ids };
}

describe("deleteWorkspace", () => {
  it.each([
    ["the current one", 2, 2, true, ["A", "B"], "A"],
    ["another one", 0, 2, true, ["B", "C"], "C"],
    ["the first while current", 0, 0, true, ["B", "C"], "B"],
  ])("deleting %s", (_l, del, current, ok, left, now) => {
    const { ws, ids } = three();
    ws.setCurrentWorkspace(ws.availableWorkspaces[current]);
    expect(ws.deleteWorkspace(ids[del])).toBe(ok);
    expect(ws.availableWorkspaces.map((w) => w.name)).toEqual(left);
    expect(ws.currentWorkspace.name).toBe(now);
  });

  it.each([
    ["an unknown id", "nope"],
    ["an empty id", ""],
    ["a name instead of an id", "A"],
  ])("reports failure for %s", (_l, id) => {
    const { ws } = three();
    expect(ws.deleteWorkspace(id)).toBe(false);
    expect(ws.availableWorkspaces).toHaveLength(3);
  });

  it("removes the workspace's stores and what they saved in localStorage", () => {
    const saved = new Map<string, string>();
    vi.stubGlobal("localStorage", { removeItem: (key: string) => void saved.delete(key) });
    try {
      const { ws, ids } = three();
      ws.availableWorkspaces.forEach((w) => w.dataStore().setCurrentDataFrame(`{"in":"${w.name}"}`));
      for (const id of ids) for (const part of ["file", "sigma", "data"]) saved.set(`${id}-${part}`, "{}");
      ws.deleteWorkspace(ids[1]);
      expect([...saved.keys()].filter((key) => key.startsWith(ids[1]))).toEqual([]);
      expect(saved.size).toBe(6);
      const state = getActivePinia()!.state.value;
      expect(Object.keys(state).filter((key) => key.startsWith(ids[1]))).toEqual([]);
      expect(ws.availableWorkspaces.map((w) => w.dataStore().current_data_frame)).toEqual(['{"in":"A"}', '{"in":"C"}']);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("never deletes the last workspace", () => {
    const ws = useWorkspaceStore();
    const only = ws.newWorkspace("Only", "free");
    expect(ws.deleteWorkspace(only.id)).toBe(false);
    expect(ws.availableWorkspaces).toHaveLength(1);
  });
});

describe("renameWorkspace", () => {
  it.each([
    ["New", "New"],
    ["  Padded  ", "Padded"],
    ["Ünïcødé ✓", "Ünïcødé ✓"],
  ])("renames to %j", (name, expected) => {
    const { ws, ids } = three();
    expect(ws.renameWorkspace(ids[0], name)).toBe(true);
    expect(ws.availableWorkspaces[0].name).toBe(expected);
  });

  it.each([[""], ["   "], ["\t\n"]])("refuses the empty name %j", (name) => {
    const { ws, ids } = three();
    expect(ws.renameWorkspace(ids[0], name)).toBe(false);
    expect(ws.availableWorkspaces[0].name).toBe("A");
  });

  it("refuses an unknown id", () => {
    const { ws } = three();
    expect(ws.renameWorkspace("nope", "X")).toBe(false);
  });
});

describe("newWorkspace", () => {
  it.each(["splunk", "elasticsearch", "loki"])("starts with the default SIEM %s and becomes current", (siem) => {
    useSettingsStore().defaultSIEM = siem;
    const ws = useWorkspaceStore();
    const w = ws.newWorkspace("N", "free");
    expect(ws.currentWorkspaceID).toBe(w.id);
    expect(w.sigmaStore().selected_siem).toBe(siem);
  });

  it("gives each workspace its own stores", () => {
    const { ws } = three();
    const [a, b] = ws.availableWorkspaces;
    a.fileStore().addFile({ name: "only_in_a", content: "", type: "sigma" });
    expect(b.fileStore().files).toHaveLength(0);
  });
});

describe("restoring persisted workspaces", () => {
  it("rebuilds stores for each saved workspace", () => {
    const state = deserializeWorkspaceState(
      JSON.stringify({
        currentWorkspaceID: "b",
        availableWorkspaces: [
          { id: "a", name: "A", plan: "free" },
          { id: "b", name: "B", plan: "free" },
        ],
      }),
    );
    expect(state.availableWorkspaces.map((w: any) => w.id)).toEqual(["a", "b"]);
    expect(typeof state.availableWorkspaces[0].fileStore).toBe("function");
    expect(state.currentWorkspaceID).toBe("b");
  });

  it.each([
    ["no workspace list", {}],
    ["a list that is not an array", { availableWorkspaces: { a: 1 } }],
    ["entries without an id", { availableWorkspaces: [{ name: "x" }, null, "y"] }],
  ])("survives saved state with %s", (_l, saved) => {
    const state = deserializeWorkspaceState(JSON.stringify(saved));
    expect(state.availableWorkspaces).toEqual([]);
  });

  it("names a saved workspace that has none", () => {
    const state = deserializeWorkspaceState(JSON.stringify({ availableWorkspaces: [{ id: "a" }] }));
    expect(state.availableWorkspaces[0].name).toBeTruthy();
    expect(state.availableWorkspaces[0].plan).toBe("free");
  });
});

describe("currentWorkspace", () => {
  it.each([
    ["an id that no longer exists", "gone"],
    ["an empty id", ""],
  ])("falls back to the first workspace for %s", (_l, id) => {
    const { ws } = three();
    ws.currentWorkspaceID = id;
    expect(ws.currentWorkspace.name).toBe("A");
  });
});

describe("workspaceFromExample", () => {
  const seed = {
    name: "DCSync",
    siem: "kusto",
    pipelines: ["microsoft_xdr"],
    files: [
      { name: "dcsync", content: "title: DCSync\n", type: "sigma" as const },
      { name: "docs_filter", content: "title: Allowed\n", type: "filter" as const },
    ],
    events: '{"EventID":4662}',
    origin: "deeper/dcsync#allow-named-accounts",
  };

  it("opens the rule, its files, target and events in a new current workspace", () => {
    const ws = useWorkspaceStore();
    const w = ws.workspaceFromExample(seed);
    expect(ws.currentWorkspace.id).toBe(w.id);
    expect(w.origin).toBe("deeper/dcsync#allow-named-accounts");
    const fs = w.fileStore();
    expect(fs.files.map((f) => [f.name, f.type])).toEqual([
      ["dcsync", "sigma"],
      ["docs_filter", "filter"],
    ]);
    expect(fs.currentlyOpenFileId).toBe(fs.files[0].id);
    expect(w.sigmaStore().selected_siem).toBe("kusto");
    expect(w.sigmaStore().selected_pipelines).toEqual(["microsoft_xdr"]);
    expect(w.sigmaStore().active_sigma_rule_file_id).toBe(fs.files[0].id);
    expect(w.dataStore().current_data_frame).toBe('{"EventID":4662}');
  });

  it("numbers a name that is taken", () => {
    const ws = useWorkspaceStore();
    ws.newWorkspace("DCSync", "free");
    ws.workspaceFromExample(seed);
    expect(ws.availableWorkspaces.map((w) => w.name).filter((n) => n.startsWith("DCSync"))).toEqual(["DCSync", "DCSync (2)"]);
  });

  it("reuses the workspace an unedited example opened in", () => {
    const ws = useWorkspaceStore();
    const first = ws.workspaceFromExample(seed);
    ws.newWorkspace("Other", "free");
    const again = ws.workspaceFromExample(seed);
    expect(again.id).toBe(first.id);
    expect(ws.currentWorkspace.id).toBe(first.id);
    expect(ws.availableWorkspaces.filter((w) => w.origin === seed.origin)).toHaveLength(1);
  });

  it("refills an unedited workspace when the example changed on the page", () => {
    const ws = useWorkspaceStore();
    const first = ws.workspaceFromExample(seed);
    const edited = { ...seed, files: [{ ...seed.files[0], content: "title: DCSync v2\n" }] };
    expect(ws.workspaceFromExample(edited).id).toBe(first.id);
    expect(first.fileStore().files.map((f) => f.content)).toEqual(["title: DCSync v2\n"]);
  });

  it("opens a new workspace once the old one was edited", () => {
    const ws = useWorkspaceStore();
    const first = ws.workspaceFromExample(seed);
    first.fileStore().files[0].content = "title: Mine now\n";
    const second = ws.workspaceFromExample(seed);
    expect(second.id).not.toBe(first.id);
    expect(first.fileStore().files[0].content).toBe("title: Mine now\n");
    expect(second.name).toBe("DCSync (2)");
  });

  it("carries the page's expectations and output format", () => {
    const ws = useWorkspaceStore();
    const w = ws.workspaceFromExample({ ...seed, siem: "splunk", pipelines: [], expectations: [{ expect: true, note: "attacker" }], format: "savedsearches" });
    expect(w.dataStore().expectations).toEqual([{ expect: true, note: "attacker" }]);
    expect(w.sigmaStore().output_formats).toEqual({ splunk: "savedsearches" });
    // Uploading other data drops them
    w.dataStore().setCurrentDataFrame('{"a":1}');
    expect(w.dataStore().expectations).toBeNull();
  });
});

describe("recent workspaces and copies", () => {
  it("lists the others, the last used first", () => {
    const { ws, ids } = three();
    ws.setCurrentWorkspace(ws.availableWorkspaces[0]);
    expect(ws.recentWorkspaces.map((w) => w.name)).toEqual(["C", "B"]);
    ws.setCurrentWorkspace(ws.availableWorkspaces[1]);
    expect(ws.recentWorkspaces[0].id).toBe(ids[0]);
  });
  it("copies files, settings and events under ids of their own", () => {
    const { ws } = three();
    const from = ws.currentWorkspace;
    const id = from.fileStore().addFile({ name: "r", content: "title: r", type: "sigma" });
    from.fileStore().addFile({ name: "f", content: "title: f", type: "filter", off: true });
    from.sigmaStore().$patch({ selected_siem: "loki", active_sigma_rule_file_id: id });
    from.dataStore().setCurrentDataFrame('{"a":1}');
    const copy = ws.duplicateWorkspace(from);
    const files = copy.fileStore().files;
    expect([copy.name, copy.sigmaStore().selected_siem, copy.dataStore().current_data_frame]).toEqual(["C copy", "loki", '{"a":1}']);
    expect(files.map((f) => [f.name, !!f.off])).toEqual([
      ["f", true],
      ["r", false],
    ]);
    expect(copy.sigmaStore().active_sigma_rule_file_id).toBe(files[1].id);
    copy.fileStore().updateFile(files[1].id, "changed");
    expect(from.fileStore().getFile(id)?.content).toBe("title: r");
  });
});
