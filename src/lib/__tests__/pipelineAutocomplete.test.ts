// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { sigmaCompletion, currentPipelineItem } from "@/lib/sigma/autocomplete/index.ts";

/** Run every completion source at the `|` in `doc` and collect the labels. */
function complete(doc: string, explicit = true): string[] {
  const pos = doc.indexOf("|");
  const value = doc.slice(0, pos) + doc.slice(pos + 1);
  const before = value.slice(0, pos);
  const lineBefore = before.slice(before.lastIndexOf("\n") + 1);
  const base = { before, lineBefore, pos, explicit, language: "yaml" };
  const editor = { value } as never;
  const context = { ...base, ...sigmaCompletion.context(base, editor) };
  return sigmaCompletion.sources.flatMap((source) => {
    const result = source(context as never, editor);
    return result ? result.options.map((o) => o.label) : [];
  });
}

describe("pipeline autocomplete", () => {
  it("finds the item under the cursor", () => {
    expect(currentPipelineItem("transformations:\n  - id: a\n    type: case\n    ")).toEqual({ type: "case", keys: ["id", "type"] });
    expect(currentPipelineItem("transformations:\n  - ")).toEqual({ type: undefined, keys: [] });
  });

  it("offers every pySigma transformation type", () => {
    const labels = complete("name: x\ntransformations:\n  - type: |");
    expect(labels).toEqual(expect.arrayContaining(["field_name_mapping", "case", "map_string", "strict_field_mapping_failure"]));
  });

  it("offers the parameters of the item's type, not those it already has", () => {
    const labels = complete("transformations:\n  - type: replace_string\n    regex: a\n    |");
    expect(labels).toContain("replacement");
    expect(labels).toContain("skip_special");
    expect(labels).not.toContain("regex");
    expect(labels).not.toContain("mapping");
    expect(labels).toContain("rule_conditions");
  });

  it("offers condition types and parameters inside condition lists", () => {
    expect(complete("transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - type: |")).toEqual(
      expect.arrayContaining(["logsource", "tag", "is_sigma_rule"]),
    );
    const params = complete("transformations:\n  - type: field_name_suffix\n    rule_conditions:\n      - type: logsource\n        |");
    expect(params).toEqual(expect.arrayContaining(["category", "product", "service"]));
    expect(params).not.toContain("suffix");
  });

  it("offers the allowed values of Literal parameters", () => {
    expect(complete("transformations:\n  - type: case\n    method: |")).toEqual(["lower", "upper", "snake_case"]);
    expect(complete("transformations:\n  - type: field_name_suffix\n    rule_cond_op: |")).toEqual(["and", "or"]);
  });

  it("offers finalizer types", () => {
    expect(complete("transformations: []\nfinalizers:\n  - type: |")).toEqual(expect.arrayContaining(["concat", "json", "template"]));
  });
});
