import { afterEach, describe, expect, it, vi } from "bun:test";
import JSZip from "jszip";
import { exportWorkspace, workspaceReadme, workspaceZip } from "@/lib/exportWorkspace";
import type { FileItem, FileType } from "@/types/types";

let n = 0;
const file = (name: string, type: FileType = "sigma", content = `title: ${name}\n`): FileItem => ({ id: `f${n++}`, name, type, content });

/** Paths of the files (not folders) in the zip, with their contents. */
async function entries(files: FileItem[], siem?: string): Promise<Record<string, string>> {
  const zip = await JSZip.loadAsync(await workspaceZip(files, siem).generateAsync({ type: "uint8array" }));
  const out: Record<string, string> = {};
  for (const [path, entry] of Object.entries(zip.files)) if (!entry.dir) out[path] = await entry.async("string");
  return out;
}

describe("workspaceZip", () => {
  it.each([
    ["sigma", "rules/a.yaml"],
    // Correlation rules must sit with the rules they refer to: the README converts ./rules
    ["correlation", "rules/a.yaml"],
    ["pipeline", "pipelines/a.yaml"],
    ["filter", "filters/a.yaml"],
  ] as const)("puts a %s file in %s", async (type, path) => {
    const files = await entries([file("a", type, "content")]);
    expect(files[path]).toBe("content");
  });

  it.each([
    [
      [
        ["a", "sigma"],
        ["a", "sigma"],
      ],
      ["rules/a.yaml", "rules/a_1.yaml"],
    ],
    [
      [
        ["a", "sigma"],
        ["a", "sigma"],
        ["a_1", "sigma"],
      ],
      ["rules/a.yaml", "rules/a_1.yaml", "rules/a_1_1.yaml"],
    ],
    [
      [
        ["a_1", "sigma"],
        ["a", "sigma"],
        ["a", "sigma"],
      ],
      ["rules/a_1.yaml", "rules/a.yaml", "rules/a_2.yaml"],
    ],
    // Different folders don't clash
    [
      [
        ["a", "sigma"],
        ["a", "pipeline"],
        ["a", "filter"],
      ],
      ["rules/a.yaml", "pipelines/a.yaml", "filters/a.yaml"],
    ],
    // A correlation and a rule of the same name do
    [
      [
        ["a", "sigma"],
        ["a", "correlation"],
      ],
      ["rules/a.yaml", "rules/a_1.yaml"],
    ],
    // One file on case-insensitive file systems
    [
      [
        ["Rule", "sigma"],
        ["rule", "sigma"],
      ],
      ["rules/Rule.yaml", "rules/rule_1.yaml"],
    ],
    // No path separators or characters Windows refuses
    [
      [
        ["../evil", "sigma"],
        ["a/b", "sigma"],
        ["c\\d", "sigma"],
        ['e:f*g?"h<i>j|k', "sigma"],
      ],
      ["rules/_evil.yaml", "rules/a_b.yaml", "rules/c_d.yaml", "rules/e_f_g_h_i_j_k.yaml"],
    ],
    [
      [
        ["", "sigma"],
        ["..", "sigma"],
        [" spaced ", "sigma"],
      ],
      ["rules/file.yaml", "rules/file_1.yaml", "rules/spaced.yaml"],
    ],
    [
      [
        ["Règle ✓", "sigma"],
        ["规则", "pipeline"],
      ],
      ["rules/Règle ✓.yaml", "pipelines/规则.yaml"],
    ],
  ] as [[string, FileType][], string[]][])("%j are saved as %j, each with its content", async (named, expected) => {
    const files = named.map(([name, type], i) => file(name, type, `content ${i}`));
    const out = await entries(files);
    delete out["README.md"];
    expect(Object.keys(out).sort()).toEqual([...expected].sort());
    expect(Object.values(out).sort()).toEqual(files.map((f) => f.content).sort());
  });

  it("always has the three folders and a README", async () => {
    const zip = await JSZip.loadAsync(await workspaceZip([file("a")]).generateAsync({ type: "uint8array" }));
    expect(Object.keys(zip.files).sort()).toEqual(["README.md", "filters/", "pipelines/", "rules/", "rules/a.yaml"]);
  });
});

describe("workspaceReadme", () => {
  it.each([
    ["splunk", "### For Splunk", "--target splunk"],
    ["loki", "### For Grafana Loki", "--target loki"],
    ["esql", "in ESQL format", "--target esql"],
    ["kusto", "### For KQL (Kusto)", "--target kusto"],
    ["opensearch", "### For OpenSearch", "--target opensearch_lucene"],
  ])("for %s says %j and %j", (siem, heading, target) => {
    const readme = workspaceReadme(siem);
    expect(readme).toContain(heading);
    expect(readme).toContain(target);
    expect(readme).not.toContain("undefined");
  });

  it.each([undefined, "", "not_a_siem"])("is readable without a known SIEM (%j)", (siem) => {
    const readme = workspaceReadme(siem);
    expect(readme).not.toMatch(/undefined|For \n|For <|for <|your  /);
    expect(readme).toContain("sigma convert");
  });
});

describe("exportWorkspace", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("keeps the download URL alive after the click", async () => {
    const link = { href: "", download: "", click: vi.fn() };
    vi.stubGlobal("document", { createElement: () => link });
    const revoke = vi.fn();
    vi.stubGlobal("URL", { createObjectURL: () => "blob:x", revokeObjectURL: revoke });
    exportWorkspace([file("a")], "splunk");
    await vi.waitFor(() => expect(link.click).toHaveBeenCalled());
    expect(link.download).toBe("detection_studio_export.zip");
    // Revoking right away can cancel the download (Firefox)
    expect(revoke).not.toHaveBeenCalled();
  });

  it("does nothing without files", () => {
    const createElement = vi.fn();
    vi.stubGlobal("document", { createElement });
    exportWorkspace([]);
    expect(createElement).not.toHaveBeenCalled();
  });
});
