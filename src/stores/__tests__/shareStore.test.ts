import { beforeEach, describe, expect, it, vi } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { nextTick } from "vue";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import oldLinks from "./oldLinks.json";
import { decodeSharePayload, encodeSharePayload, importedWorkspaceName, MAX_SHARED_DATA, useWorkspaceSharingStore } from "@/stores/ShareStore";

vi.spyOn(console, "warn").mockImplementation(() => {});

beforeEach(() => setActivePinia(createPinia()));

const share = (workspace: unknown, version = "1.0") => encodeSharePayload({ workspace, timestamp: 0, version } as any);

describe("share payload encoding", () => {
  it.each([
    ["ascii", "Default"],
    ["unicode", "Règles — 検出 🚀"],
    ["base64 specials", "???>>>~~~"],
    ["empty", ""],
  ])("round-trips a %s name", (_l, name) => {
    const encoded = share({ id: "x", name, plan: "free" });
    expect(encoded).not.toMatch(/[+/=]/);
    expect(decodeSharePayload(encoded).workspace.name).toBe(name);
  });

  it.each([
    ["an empty hash", ""],
    ["a page anchor", "section-2"],
    ["not base64", "%%%"],
    ["base64 of plain text", btoa("hello")],
    ["JSON without a workspace", btoa(JSON.stringify({ version: "1.0" }))],
    ["a workspace that is not an object", btoa(JSON.stringify({ workspace: "x" }))],
    ["a workspace without a name", btoa(JSON.stringify({ workspace: { id: "x" } }))],
    ["a JSON array", btoa("[1,2]")],
    ["JSON null", btoa("null")],
  ])("rejects %s with an error", (_l, hash) => {
    expect(() => decodeSharePayload(hash)).toThrow();
  });
});

describe("importedWorkspaceName", () => {
  it.each([
    ["Default", [], "Default (Imported)"],
    ["Default", ["Other"], "Default (Imported)"],
    ["Default", ["Default"], "Default (1) (Imported)"],
    ["Default", ["Default", "Default (1) (Imported)"], "Default (2) (Imported)"],
    ["Default", ["Default (Imported)"], "Default (1) (Imported)"],
    ["Default", ["Default", "Default (1)", "Default (2)"], "Default (3) (Imported)"],
    ["Default (1)", ["Default (1)"], "Default (2) (Imported)"],
    // A workspace that was itself imported is shared again
    ["Rules (Imported)", [], "Rules (Imported)"],
    ["Rules (Imported)", ["Rules"], "Rules (1) (Imported)"],
    ["Rules (Imported) (Imported)", [], "Rules (Imported)"],
    ["Rules (1) (Imported)", ["Rules (1) (Imported)"], "Rules (2) (Imported)"],
    // Names that only look similar do not collide
    ["Default", ["Default copy", "default"], "Default (Imported)"],
  ])("%j next to %j → %j", (shared, existing, expected) => {
    expect(importedWorkspaceName(shared, existing)).toBe(expected);
  });
});

describe("serializeWorkspace shares settings and files, not session state", () => {
  async function workspaceWithState() {
    const ws = useWorkspaceStore();
    const w = ws.newWorkspace("Shared", "free");
    const fs = w.fileStore();
    fs.addFile({ name: "rule", content: "title: x", type: "sigma" });
    fs.startRename(fs.files[0].id);
    const sigma = w.sigmaStore();
    sigma.selected_siem = "elasticsearch";
    // session state, e.g. matches holding the (private, unshared) sample data
    sigma.search_results = {
      matches: [{ event: { password: "hunter2" }, index: 0, matched_rules: [] }],
      stats: { totalMatches: 1, totalRecords: 1 },
      fieldAnalysis: { ruleFields: [], dataFields: [], missingFields: [] },
    };
    sigma.is_searching = true;
    sigma.isReady = true;
    sigma.siem_conversion_error = "boom";
    await nextTick();
    return w;
  }

  it("does not carry sample data in evaluation results", async () => {
    const w = await workspaceWithState();
    const s = useWorkspaceSharingStore().serializeWorkspace(w);
    expect(JSON.stringify(s)).not.toContain("hunter2");
  });

  it.each(["search_results", "is_searching", "isReady", "siem_conversion_error", "siem_query", "siem_fields", "backend_description"])(
    "leaves out sigma %s",
    async (key) => {
      const w = await workspaceWithState();
      const s = useWorkspaceSharingStore().serializeWorkspace(w);
      expect(s.sigmaState).not.toHaveProperty(key);
    },
  );

  it.each(["fileBeingEdited", "editingFileName"])("leaves out file %s", async (key) => {
    const w = await workspaceWithState();
    const s = useWorkspaceSharingStore().serializeWorkspace(w);
    expect(s.fileState).not.toHaveProperty(key);
  });

  it.each(["selected_siem", "selected_pipelines", "output_formats", "backend_options", "active_sigma_rule_file_id"])("keeps sigma %s", async (key) => {
    const w = await workspaceWithState();
    const s = useWorkspaceSharingStore().serializeWorkspace(w);
    expect(s.sigmaState).toHaveProperty(key);
  });
});

describe("docs links", () => {
  const base = { id: "old", name: "S", plan: "free" };

  it("restores a docs example's events and origin", () => {
    const w = useWorkspaceSharingStore().deserializeWorkspace({
      ...base,
      dataState: { current_data_frame: '{"a":1}' },
      origin: "deeper/dcsync#allow-named-accounts",
    } as any);
    expect(w.dataStore().current_data_frame).toBe('{"a":1}');
    expect(w.origin).toBe("deeper/dcsync#allow-named-accounts");
  });

  it.each([
    ["too much data", { dataState: { current_data_frame: "x".repeat(MAX_SHARED_DATA + 1) } }],
    ["data that is not text", { dataState: { current_data_frame: { a: 1 } } }],
    ["an origin that is a URL", { origin: "https://example.com/x" }],
  ])("ignores %s", (_l, extra) => {
    const w = useWorkspaceSharingStore().deserializeWorkspace({ ...base, ...extra } as any);
    expect(w.dataStore().current_data_frame).toBeNull();
    expect(w.origin).toBeUndefined();
  });
});

describe("deserializeWorkspace", () => {
  const files = [
    { id: "r1", name: "rule", content: "title: x", type: "sigma" },
    { id: "p1", name: "pipe", content: "name: p", type: "pipeline" },
  ];

  it("restores files and settings under a new id", () => {
    const store = useWorkspaceSharingStore();
    const w = store.deserializeWorkspace({
      id: "old",
      name: "S",
      plan: "free",
      fileState: { files, openFiles: ["r1"], currentlyOpenFileId: "r1" },
      sigmaState: { selected_siem: "loki", active_sigma_rule_file_id: "r1" },
    });
    expect(w.id).not.toBe("old");
    expect(w.fileStore().files.map((f) => f.id)).toEqual(["r1", "p1"]);
    expect(w.sigmaStore().selected_siem).toBe("loki");
    expect(w.sigmaStore().active_sigma_rule_file_id).toBe("r1");
  });

  // Links made by older versions carried the whole store state
  it.each([
    ["isReady", true, false],
    ["is_searching", true, false],
    ["search_error", "old", ""],
    ["siem_conversion_error", "old", ""],
    ["validation_loading", true, false],
  ])("ignores session state %s from an old link", (key, shared, expected) => {
    const w = useWorkspaceSharingStore().deserializeWorkspace({
      id: "old",
      name: "S",
      plan: "free",
      sigmaState: { selected_siem: "splunk", [key]: shared },
    });
    expect((w.sigmaStore() as any)[key]).toEqual(expected);
  });

  it("ignores a rename in progress from an old link", () => {
    const fs = useWorkspaceSharingStore()
      .deserializeWorkspace({
        id: "old",
        name: "S",
        plan: "free",
        fileState: { files, openFiles: [], currentlyOpenFileId: null, fileBeingEdited: "r1", editingFileName: "zzz" },
      })
      .fileStore();
    expect(fs.fileBeingEdited).toBeNull();
    expect(fs.editingFileName).toBe("");
  });

  it.each([
    ["open ids of missing files", { openFiles: ["r1", "gone"], currentlyOpenFileId: "r1" }, ["r1"], "r1"],
    ["a current file that is missing", { openFiles: ["r1"], currentlyOpenFileId: "gone" }, ["r1"], "r1"],
    ["a current file that is not open", { openFiles: ["r1"], currentlyOpenFileId: "p1" }, ["r1", "p1"], "p1"],
    ["no open files", { openFiles: [], currentlyOpenFileId: null }, [], null],
    ["openFiles that is not a list", { openFiles: "r1", currentlyOpenFileId: null }, [], null],
  ])("repairs %s", (_l, state, open, current) => {
    const fs = useWorkspaceSharingStore()
      .deserializeWorkspace({ id: "o", name: "S", plan: "free", fileState: { files, ...state } })
      .fileStore();
    expect(fs.openFiles).toEqual(open);
    expect(fs.currentlyOpenFileId).toBe(current);
  });

  it.each([
    ["a file without content", { id: "a", name: "a", type: "sigma" }],
    ["a file of an unknown type", { id: "a", name: "a", content: "", type: "notebook" }],
    ["a file without an id", { name: "a", content: "", type: "sigma" }],
    ["a non-object", "rule.yml"],
  ])("drops %s", (_l, bad) => {
    const fs = useWorkspaceSharingStore()
      .deserializeWorkspace({ id: "o", name: "S", plan: "free", fileState: { files: [...files, bad] } })
      .fileStore();
    expect(fs.files.map((f) => f.id)).toEqual(["r1", "p1"]);
  });

  it.each([
    ["a missing file", "gone", ""],
    ["a pipeline", "p1", ""],
    ["a rule", "r1", "r1"],
  ])("an active rule id pointing to %s", (_l, active, expected) => {
    const w = useWorkspaceSharingStore().deserializeWorkspace({
      id: "o",
      name: "S",
      plan: "free",
      fileState: { files },
      sigmaState: { active_sigma_rule_file_id: active },
    });
    expect(w.sigmaStore().active_sigma_rule_file_id).toBe(expected);
  });
});

describe("importing from the page URL", () => {
  it.each([
    ["a page anchor", "#section"],
    ["garbage", "#%%%"],
    ["a payload without a workspace", "#" + btoa(JSON.stringify({ version: "1.0" }))],
    ["a damaged compressed link", "#1.AAAA"],
  ])("ignores %s without throwing", async (_l, hash) => {
    vi.stubGlobal("window", { location: { hash, pathname: "/", search: "" } });
    vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const ws = useWorkspaceStore();
      await ws.loadWorkspaceFromHash();
      expect(ws.availableWorkspaces).toHaveLength(0);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it.each([
    [[], "Default (Imported)"],
    [["Default"], "Default (1) (Imported)"],
  ])("imports a shared workspace next to %j as %j", async (existing, expected) => {
    const hash = share({ id: "x", name: "Default", plan: "free" });
    vi.stubGlobal("window", { location: { hash: "#" + hash, pathname: "/", search: "" } });
    const history = { state: null, pushState: vi.fn(), replaceState: vi.fn() };
    vi.stubGlobal("history", history);
    vi.stubGlobal("document", { title: "" });
    try {
      const ws = useWorkspaceStore();
      for (const name of existing) ws.newWorkspace(name, "free");
      await ws.loadWorkspaceFromHash();
      expect(ws.currentWorkspace.name).toBe(expected);
      expect(ws.availableWorkspaces).toHaveLength(existing.length + 1);
      // The share URL is replaced, so Back does not return to it and import it again
      expect(history.replaceState).toHaveBeenCalledWith(null, "", "/");
      expect(history.pushState).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

// Links are in tickets, chats and blog posts for good. These were written by the version before compression.
describe("links from before compression", () => {
  it("opens a Studio link", async () => {
    const w = await useWorkspaceSharingStore().reconstructFromUrl(oldLinks.studio);
    expect(w.name).toBe("Backup hunt (Imported)");
    const { selected_siem, selected_pipelines, active_sigma_rule_file_id } = w.sigmaStore();
    expect({ selected_siem, selected_pipelines, active_sigma_rule_file_id }).toEqual({
      selected_siem: "esql",
      selected_pipelines: ["ecs_windows"],
      active_sigma_rule_file_id: "r1",
    });
    expect(w.fileStore().openFiles).toEqual(["p1", "r1"]);
    expect(w.fileStore().currentlyOpenFileId).toBe("r1");
    expect(w.fileStore().files.map((f) => f.name)).toEqual(["whoami", "rename"]);
    expect(w.fileStore().files[0].content).toContain("vérifié");
  });
  it("opens a docs link with its events", async () => {
    const w = await useWorkspaceSharingStore().reconstructFromUrl(oldLinks.docs);
    expect(w).toMatchObject({ origin: "deeper/whoami#example" });
    expect(w.dataStore().current_data_frame).toContain("whoami.exe");
  });
});

describe("compressed links", () => {
  const page = (hash: string) => {
    vi.stubGlobal("window", { location: { hash, pathname: "/", search: "", origin: "https://detection.studio" } });
    vi.stubGlobal("history", { state: null, replaceState: vi.fn() });
    vi.stubGlobal("document", { title: "" });
  };

  it("go from one Studio to another", async () => {
    page("");
    try {
      const old = await useWorkspaceSharingStore().reconstructFromUrl(oldLinks.studio);
      const texts = old.fileStore().files.map((f) => f.content);
      const url = await useWorkspaceSharingStore().generateShareableUrl(old);
      expect(url).toStartWith("https://detection.studio/#1.");
      expect(url.length).toBeLessThan(oldLinks.studio.length / 3);

      setActivePinia(createPinia());
      page(new URL(url).hash);
      const ws = useWorkspaceStore();
      await ws.loadWorkspaceFromHash();
      expect(ws.availableWorkspaces.map((w) => w.name)).toEqual(["Backup hunt (Imported)"]);
      const files = ws.currentWorkspace.fileStore();
      expect(files.files.map((f) => f.content)).toEqual(texts);
      expect(files.getActiveFile()?.name).toBe("whoami");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("keep a workspace the reader already had", async () => {
    page("");
    try {
      const url = await useWorkspaceSharingStore().generateShareableUrl(await useWorkspaceSharingStore().reconstructFromUrl(oldLinks.docs));
      page(new URL(url).hash);
      const ws = useWorkspaceStore();
      ws.newWorkspace("Default", "free");
      await ws.loadWorkspaceFromHash();
      expect(ws.availableWorkspaces.map((w) => w.name)).toEqual(["Default", "Docs example (Imported)"]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
