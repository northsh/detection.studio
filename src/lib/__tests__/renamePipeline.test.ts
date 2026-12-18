import { describe, expect, it } from "vitest";
import * as yaml from "js-yaml";
import { planRename, suggestName, RENAME_FILE } from "@/lib/renamePipeline";
import { valueRange } from "@/lib/reveal";
import { validatePipeline } from "@/lib/sigma/validatePipeline";

const mappingOf = (content: string) =>
  (yaml.load(content) as { transformations: { mapping: Record<string, string> }[] }).transformations[0].mapping;

describe("planRename", () => {
  it("starts a rename pipeline", () => {
    const plan = planRename([], "CommandLine", "CommandLine", "command_line");
    expect(plan.kind).toBe("create");
    if (plan.kind !== "create") return;
    expect(plan.name).toBe(RENAME_FILE);
    expect(mappingOf(plan.content)).toEqual({ CommandLine: "command_line" });
    expect(validatePipeline(plan.content)).toEqual([]);
  });

  it("maps both names through one anchored value when a pipeline renamed the field", () => {
    const plan = planRename([], "CommandLine", "process.command_line", "cmd");
    if (plan.kind !== "create") throw new Error(plan.kind);
    expect(mappingOf(plan.content)).toEqual({ CommandLine: "cmd", "process.command_line": "cmd" });
    expect(plan.content).toMatch(/CommandLine: &\S+ cmd\n.*process\.command_line: \*/);
  });

  it("edits the entry of a pipeline that already renames the field", () => {
    const file = { id: "a", name: "mine", content: "name: x\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      Image: exe\n" };
    expect(planRename([file], "Image", "exe", "y")).toEqual({ kind: "existing", fileId: "a", key: "Image" });
  });

  it("adds to an existing renaming pipeline and keeps its comments", () => {
    const content = "# my renames\nname: x\npriority: 10\ntransformations:\n  - id: m\n    type: field_name_mapping # rename\n    mapping:\n      Image: exe\n";
    const plan = planRename([{ id: "b", name: "renames", content }], "User", "User", "user");
    if (plan.kind !== "update") throw new Error(plan.kind);
    expect(plan.fileId).toBe("b");
    expect(plan.content).toContain("# my renames");
    expect(plan.content).toContain("# rename");
    expect(mappingOf(plan.content)).toEqual({ Image: "exe", User: "user" });
  });

  it("ignores pipelines without a field mapping", () => {
    const other = { id: "c", name: "stats", content: "name: s\npostprocessing:\n  - type: simple_template\n    template: '{query}'\n" };
    expect(planRename([other], "Image", "Image", "exe").kind).toBe("create");
  });
});

describe("suggestName", () => {
  it.each([
    ["CommandLine", "command_line"],
    ["process.command_line", "command_line"],
    ["image", "image_renamed"],
    ["@Image", "image"],
    ["EventID", "event_id"],
  ])("%s → %s", (field, name) => expect(suggestName(field)).toBe(name));
});

describe("valueRange", () => {
  const text = "a: 1\nfilter:\n  selection:\n    - CommandLine: CHANGE_ME\n    - 'EventID': \"4689\"\nmap:\n  Image: &x exe\n";
  const pick = (key: string) => {
    const r = valueRange(text, key);
    return r && text.slice(...r);
  };
  it("selects plain, quoted and anchored values", () => {
    expect(pick("CommandLine")).toBe("CHANGE_ME");
    expect(pick("EventID")).toBe("4689");
    expect(pick("Image")).toBe("exe");
    expect(pick("Missing")).toBeNull();
  });
});
