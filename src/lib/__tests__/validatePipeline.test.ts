import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { initSync, evaluate } from "@/lib/rsigma-wasm/pkg/rsigma_wasm";
import {
  validatePipeline,
  RSIGMA_TRANSFORMATION_KEYS,
  RSIGMA_CONDITION_TYPES,
} from "@/lib/sigma/validatePipeline";
import { PIPELINE_SCHEMA } from "@/lib/sigma/pipelineSchema";
import type { PipelineParam } from "@/lib/sigma/pipelineSchemaTypes";
import { PIPELINE_EXAMPLES, renderPipelineExample } from "@/templates/pipelines/catalog";
import { supportedSiems } from "@/types/SIEMs";

const RULE = `title: Test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\cmd.exe'
  condition: selection
`;

const errors = (text: string) => validatePipeline(text).filter((d) => d.severity === "error");
const warnings = (text: string) => validatePipeline(text).filter((d) => d.severity === "warning");

describe("validatePipeline", () => {
  it("accepts every pipeline example for every SIEM", () => {
    for (const siem of supportedSiems) {
      for (const example of PIPELINE_EXAMPLES) {
        const text = renderPipelineExample(example, RULE, siem.id);
        expect(validatePipeline(text), `${example.id} on ${siem.id}`).toEqual([]);
      }
    }
  });

  it("reports YAML syntax errors with their line", () => {
    const [d] = validatePipeline("name: x\ntransformations:\n  - type: [oops\n");
    expect(d.severity).toBe("error");
    expect(d.message).toMatch(/^YAML/);
  });

  it("flags unknown top-level keys with a suggestion", () => {
    const [d] = errors("name: x\ntransformation:\n  - type: field_name_suffix\n    suffix: _x\n");
    expect(d).toMatchObject({ line: 2 });
    expect(d.message).toMatch(/Unknown pipeline key 'transformation'.*Did you mean 'transformations'/);
  });

  it("flags misspelt transformation types on their line", () => {
    const text = "name: x\ntransformations:\n  - id: a\n    type: field_name_suffix\n    suffix: _x\n  - id: b\n    type: feild_name_mapping\n    mapping: {a: b}\n";
    const [d] = errors(text);
    expect(d.line).toBe(7);
    expect(d.message).toMatch(/Unknown transformation type 'feild_name_mapping'.*Did you mean 'field_name_mapping'/);
  });

  it("flags unknown and missing parameters", () => {
    const text = "transformations:\n  - type: replace_string\n    regex: a\n    replacment: b\n";
    const messages = errors(text).map((d) => d.message);
    expect(messages).toContainEqual(expect.stringMatching(/'replacment' is not a parameter of 'replace_string'. Did you mean 'replacement'/));
    expect(messages).toContainEqual(expect.stringMatching(/'replace_string' needs 'replacement'/));
  });

  it("checks values of Literal parameters", () => {
    const [d] = errors("transformations:\n  - type: case\n    method: title\n");
    expect(d.message).toMatch(/'method' of 'case' must be one of: lower, upper, snake_case/);
  });

  it("checks condition types and their parameters", () => {
    const text =
      "transformations:\n  - type: field_name_suffix\n    suffix: _x\n    rule_conditions:\n      - type: logsorce\n        product: windows\n    field_name_conditions:\n      - type: include_fields\n        field: [a]\n";
    const messages = errors(text).map((d) => d.message);
    expect(messages).toContainEqual(expect.stringMatching(/Unknown condition type 'logsorce'.*Did you mean 'logsource'/));
    expect(messages).toContainEqual(expect.stringMatching(/'field' is not a parameter of condition 'include_fields'/));
  });

  it("warns about what the sample-data evaluator cannot run", () => {
    const w = warnings(
      "transformations:\n  - type: strict_field_mapping_failure\n  - type: field_name_mapping\n    mapping: {a: b}\n    rule_conditions:\n      - type: is_sigma_rule\n",
    );
    expect(w).toHaveLength(1);
    expect(w[0].message).toMatch(/does not support 'strict_field_mapping_failure'/);
  });

  it("checks finalizers and postprocessing", () => {
    const messages = errors(
      "transformations: []\npostprocessing:\n  - type: replace\n    pattern: a\n    replacement: b\nfinalizers:\n  - type: concatenate\n",
    ).map((d) => d.message);
    expect(messages).toEqual([expect.stringMatching(/Unknown finalizer type 'concatenate'.*Did you mean 'concat'/)]);
  });
});

/** A plausible value for a parameter, enough for the parsers to accept it. */
function sampleValue(p: PipelineParam): unknown {
  if (p.values?.length) return p.values[0];
  if (/dict|Mapping/.test(p.type)) return { a: "b" };
  if (/list|Sequence/.test(p.type)) return ["a"];
  if (/bool/.test(p.type)) return true;
  if (/int|float/.test(p.type) && !/str/.test(p.type)) return 1;
  return "a";
}

describe("rsigma support tables match the real rsigma build", () => {
  beforeAll(() => {
    const wasmUrl = new URL("../rsigma-wasm/pkg/rsigma_wasm_bg.wasm", import.meta.url);
    initSync({ module: readFileSync(fileURLToPath(wasmUrl)) });
  });

  const run = (pipeline: string) =>
    JSON.parse(evaluate(RULE, "[{}]", JSON.stringify([pipeline]), "[]")) as { error?: string };

  it.each(Object.keys(PIPELINE_SCHEMA.transformations))("%s", (type) => {
    const block = PIPELINE_SCHEMA.transformations[type];
    const item: Record<string, unknown> = { type };
    for (const p of block.params) if (p.required) item[p.name] = sampleValue(p);
    const result = run(JSON.stringify({ transformations: [item] }));
    // rsigma checks keys before the type, so an unknown type with parameters
    // is reported as an unknown key
    const rejected = /unknown transformation type|unknown key/.test(result.error ?? "");
    expect(rejected, result.error).toBe(!(type in RSIGMA_TRANSFORMATION_KEYS));

    // Every key we claim rsigma accepts must not be rejected as unknown
    for (const key of RSIGMA_TRANSFORMATION_KEYS[type] ?? []) {
      const withKey = run(JSON.stringify({ transformations: [{ ...item, [key]: item[key] ?? "a" }] }));
      expect(withKey.error ?? "", `${type}.${key}`).not.toMatch(/unknown key/);
    }
  });

  it.each(Object.entries(RSIGMA_CONDITION_TYPES).flatMap(([group, types]) => types.map((t) => [group, t])))(
    "%s: %s",
    (group, type) => {
      const result = run(
        JSON.stringify({ transformations: [{ type: "field_name_suffix", suffix: "_x", [group]: [{ type }] }] }),
      );
      expect(result.error ?? "").not.toMatch(/unknown .*condition type/);
    },
  );
});
