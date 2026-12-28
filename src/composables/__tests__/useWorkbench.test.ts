import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { replaceField, readRule } from "../useInspector";
import { byStack } from "../useTargetQueries";
import { maximise, resetLayout, restoreWorkbench, setOutput, setPane, togglePane, workbench } from "../useWorkbench";
import { outputLanguageOf } from "@/lib/outputLanguage";

const before = globalThis.localStorage;
beforeEach(() => {
  const data = new Map<string, string>();
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => void data.set(k, v),
      removeItem: (k: string) => void data.delete(k),
    },
  });
  resetLayout();
});
afterEach(() => {
  resetLayout();
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: before });
});

describe("panes", () => {
  it("remembers a closed pane", () => {
    togglePane("inspector");
    expect(JSON.parse(localStorage.getItem("workbench")!).inspector).toBe(false);
    workbench.open.inspector = true;
    restoreWorkbench();
    expect(workbench.open.inspector).toBe(false);
  });
  it("keeps the defaults when what was saved cannot be read", () => {
    localStorage.setItem("workbench", "{nope");
    restoreWorkbench();
    expect(workbench.open).toEqual({ files: true, problems: false, data: true, inspector: true });
  });
  it("shows a pane that opens while another fills the window", () => {
    maximise("editor");
    expect(workbench.maximised).toBe("editor");
    setPane("problems", true);
    expect([workbench.maximised, workbench.active]).toEqual([null, "problems"]);
  });
  it("restores on the second press, and when the output changes view", () => {
    maximise("data");
    maximise("data");
    expect(workbench.maximised).toBeNull();
    maximise("editor");
    setOutput("compare");
    expect([workbench.maximised, workbench.output]).toEqual([null, "compare"]);
    setOutput("query");
  });
});

describe("the Inspector's edits", () => {
  const rule = "title: Image\ndetection:\n  a:\n    - Image|endswith: '\\\\Image: x'\n    - \"Image\": y\n      ImageLoaded: z\n  b:\n    Image: q\n";
  it("renames a field's keys and leaves values and longer names", () => {
    expect(replaceField(rule, "Image", "Process")).toBe(
      "title: Image\ndetection:\n  a:\n    - Process|endswith: '\\\\Image: x'\n    - \"Process\": y\n      ImageLoaded: z\n  b:\n    Process: q\n",
    );
  });
  it("reads the detection rule of a file with several documents", () => {
    expect(readRule("action: global\n---\ntitle: T\ndetection: {}\n").rule?.title).toBe("T");
    expect(readRule("a: [").problem).toBeTruthy();
    expect(readRule("  ")).toEqual({});
  });
});

describe("every target", () => {
  it("groups targets by the converter they run on", () => {
    expect([...byStack(["a1", "b", "a2"], (t) => t[0])]).toEqual([
      ["a", ["a1", "a2"]],
      ["b", ["b"]],
    ]);
  });
  it.each([
    ["splunk", "default", "Image=x", "splunk-spl"],
    ["splunk", "savedsearches", "[rule]\nsearch = x", "ini"],
    ["esql", "kibana_ndjson", '{"id": 1}', "json"],
    ["athena", "default", "SELECT * FROM t", "sql"],
    ["kusto", "default", "DeviceProcessEvents", "kusto"],
    ["loki", "ruler", "groups:\n- name: x", "yaml"],
  ])("highlights %s in %s", (siem, format, text, language) => {
    expect(outputLanguageOf(siem, format, text)).toBe(language);
  });
});
