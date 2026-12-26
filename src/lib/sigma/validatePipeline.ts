import * as yaml from "js-yaml";
import { PIPELINE_SCHEMA } from "./pipelineSchema";
import type { PipelineBlock } from "./pipelineSchemaTypes";

/**
 * Checks a processing pipeline YAML against what pySigma accepts (from the
 * generated schema) and what rsigma, the in-browser sample-data evaluator,
 * can run. pySigma problems are errors: conversion will fail. rsigma
 * problems are warnings: conversion works, but the pipeline is skipped when
 * evaluating sample data.
 */

export interface PipelineDiagnostic {
  /** 1-based line the problem is on (best effort). */
  line: number;
  severity: "error" | "warning";
  message: string;
}

/** Keys pySigma reads at the top level of a pipeline. */
export const PIPELINE_TOP_LEVEL_KEYS = ["name", "priority", "vars", "transformations", "postprocessing", "finalizers", "allowed_backends"] as const;

/** Keys every transformation item accepts besides its own parameters. */
export const ITEM_KEYS = [
  "id",
  "type",
  "rule_conditions",
  "rule_cond_op",
  "rule_cond_not",
  "rule_cond_expr",
  "detection_item_conditions",
  "detection_item_cond_op",
  "detection_item_cond_not",
  "detection_item_cond_expr",
  "field_name_conditions",
  "field_name_cond_op",
  "field_name_cond_not",
  "field_name_cond_expr",
] as const;

const CONDITION_GROUPS = [
  ["rule_conditions", "ruleConditions"],
  ["detection_item_conditions", "detectionItemConditions"],
  ["field_name_conditions", "fieldNameConditions"],
] as const;

/**
 * Transformation types rsigma 0.24 understands, with the keys it allows on
 * each besides the common item keys (rsigma-eval `validate_transformation_item_keys`).
 * Kept in step by `validatePipeline.test.ts`, which runs every type through
 * the real rsigma build.
 */
export const RSIGMA_TRANSFORMATION_KEYS: Record<string, readonly string[]> = {
  field_name_mapping: ["mapping"],
  field_name_prefix_mapping: ["mapping"],
  map_string: ["mapping"],
  field_name_prefix: ["prefix"],
  field_name_suffix: ["suffix"],
  drop_detection_item: [],
  value_placeholders: ["allow_unresolved", "include", "exclude"],
  wildcard_placeholders: ["include", "exclude"],
  add_condition: ["conditions", "field_refs", "negated", "prepend", "name", "template"],
  change_logsource: ["category", "product", "service"],
  replace_string: ["regex", "replacement", "skip_special", "interpret_special"],
  query_expression_placeholders: ["expression", "mapping", "include", "exclude"],
  set_state: ["key", "val", "value"],
  rule_failure: ["message"],
  detection_item_failure: ["message"],
  field_name_transform: ["transform_func", "mapping", "apply_keyword"],
  hashes_fields: ["valid_hash_algos", "field_prefix", "drop_algo_prefix", "field_to_parse"],
  set_value: ["value", "force_type"],
  convert_type: ["target_type"],
  regex: ["method"],
  add_field: ["field"],
  remove_field: ["field"],
  set_field: ["fields"],
  set_custom_attribute: ["attribute", "value"],
  case: ["case_type", "case", "method"],
  nest: ["items", "transformations"],
};

/** Transformations a backend adds to pySigma's. The Loki backend 0.17 registers this one in `sigma/pipelines/loki/loki.py`. */
const BACKEND_TRANSFORMATIONS: Record<string, PipelineBlock> = {
  set_custom_log_source: {
    doc: "Sets the stream selector of a LogQL query.",
    params: [
      { name: "selection", required: true, type: "dict" },
      { name: "case_insensitive", required: false, type: "bool", values: [true, false] },
      { name: "template", required: false, type: "bool", values: [true, false] },
    ],
  },
};

/** Condition types rsigma 0.24 understands. */
export const RSIGMA_CONDITION_TYPES = {
  rule_conditions: [
    "logsource",
    "contains_detection_item",
    "processing_item_applied",
    "processing_state",
    "is_sigma_rule",
    "is_sigma_correlation_rule",
    "rule_attribute",
    "tag",
  ],
  detection_item_conditions: ["match_string", "is_null", "processing_item_applied", "processing_state"],
  field_name_conditions: ["include_fields", "exclude_fields", "processing_item_applied", "processing_state"],
} as const;

const RSIGMA_NOTE = "Conversion still works; sample data is evaluated without this pipeline.";

type Mapping = Record<string, unknown>;
const isMapping = (v: unknown): v is Mapping => typeof v === "object" && v !== null && !Array.isArray(v);

/** Locates keys and list items in the source text, since js-yaml keeps no positions. */
class LineFinder {
  private lines: string[];
  constructor(text: string) {
    this.lines = text.split("\n");
  }

  /** Line (1-based) of a top-level key. */
  topKey(key: string): number {
    const i = this.lines.findIndex((l) => new RegExp(`^${escape(key)}\\s*:`).test(l));
    return i + 1 || 1;
  }

  /** Start lines of the items of a top-level list, e.g. `transformations`. */
  items(section: string): number[] {
    const start = this.topKey(section) - 1;
    const starts: number[] = [];
    let indent: number | null = null;
    for (let i = start + 1; i < this.lines.length; i++) {
      const line = this.lines[i];
      if (/^\S/.test(line) && !line.startsWith("#") && !line.startsWith("-")) break;
      const m = line.match(/^(\s*)-(\s|$)/);
      if (!m) continue;
      if (indent === null) indent = m[1].length;
      if (m[1].length === indent) starts.push(i + 1);
    }
    return starts;
  }

  /** First line at or after `from` (1-based), before `to`, that has `key:`. */
  key(key: string, from: number, to: number): number {
    const re = new RegExp(`^[\\s-]*${escape(key)}\\s*:`);
    for (let i = from - 1; i < Math.min(to - 1, this.lines.length); i++) {
      if (re.test(this.lines[i])) return i + 1;
    }
    return from;
  }
}

function escape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function nearest(word: string, options: string[]): string | undefined {
  // Cheap edit-distance suggestion for typos ("feild_name_mapping"), or a
  // name that starts the word ("concatenate" → "concat").
  const prefix = options.find((o) => o.length >= 4 && (word.startsWith(o) || o.startsWith(word)));
  if (prefix) return prefix;
  let best: string | undefined;
  let bestScore = Infinity;
  for (const option of options) {
    const d = distance(word, option);
    if (d < bestScore) {
      bestScore = d;
      best = option;
    }
  }
  return bestScore <= Math.max(2, Math.floor(word.length / 4)) ? best : undefined;
}

function distance(a: string, b: string): number {
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j];
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length];
}

export function didYouMean(word: string, options: string[]): string {
  const hint = nearest(word, options);
  return hint ? ` Did you mean '${hint}'?` : "";
}

/** Close to PyYAML's safe_load, which pySigma uses: merge keys (`<<: *anchor`) work. */
const PYYAML_SCHEMA = yaml.CORE_SCHEMA.withTags(yaml.mergeTag);

const YAML11_BOOLEANS = /^(yes|Yes|YES|no|No|NO|on|On|ON|off|Off|OFF)$/;

/** Check the parameters of one block (transformation, condition, finalizer). */
function checkParams(
  item: Mapping,
  block: PipelineBlock,
  allowedExtra: readonly string[],
  label: string,
  lineOf: (key: string) => number,
  out: PipelineDiagnostic[],
) {
  const params = block.params.map((p) => p.name);
  for (const key of Object.keys(item)) {
    if (allowedExtra.includes(key) || params.includes(key)) continue;
    out.push({
      line: lineOf(key),
      severity: "error",
      message: `'${key}' is not a parameter of ${label}.${didYouMean(key, params)}${params.length ? ` It accepts: ${params.join(", ")}.` : ""}`,
    });
  }
  for (const param of block.params) {
    const value = item[param.name];
    if (param.required && value === undefined) {
      out.push({ line: lineOf("type"), severity: "error", message: `${label} needs '${param.name}'.` });
    }
    if (
      value !== undefined &&
      param.values &&
      !param.values.includes(value as string) &&
      // `force_type: ~` is pySigma's default for an Optional parameter
      !(value === null && param.type === "Optional") &&
      // pySigma reads YAML 1.1, where yes/no/on/off are booleans too
      !(param.type === "bool" && typeof value === "string" && YAML11_BOOLEANS.test(value))
    ) {
      out.push({
        line: lineOf(param.name),
        severity: "error",
        message: `'${param.name}' of ${label} must be one of: ${param.values.join(", ")}.`,
      });
    }
  }
}

/**
 * Check `<group>_cond_expr` the way pySigma's ProcessingItem does: the
 * expression needs its conditions as a mapping of ids, must not be combined
 * with `<group>_cond_op`, and must reference every id, and only those.
 */
function checkConditionExpression(item: Mapping, conditionsKey: string, lineOf: (key: string) => number, out: PipelineDiagnostic[]) {
  const prefix = conditionsKey.replace(/_conditions$/, "");
  const exprKey = `${prefix}_cond_expr`;
  const opKey = `${prefix}_cond_op`;
  const expr = item[exprKey];
  if (expr === undefined || expr === null) return;
  const line = lineOf(exprKey);
  if (typeof expr !== "string") {
    out.push({ line, severity: "error", message: `'${exprKey}' must be a string.` });
    return;
  }
  if (item[opKey] === "and" || item[opKey] === "or") {
    out.push({ line: lineOf(opKey), severity: "error", message: `'${exprKey}' and '${opKey}' cannot be used together.` });
  }
  const conds = item[conditionsKey];
  if (!isMapping(conds)) {
    out.push({
      line,
      severity: "error",
      message: `'${exprKey}' needs '${conditionsKey}' as a mapping from ids to conditions.`,
    });
    return;
  }
  if (!/^[\sA-Za-z0-9_()-]*$/.test(expr)) {
    out.push({ line, severity: "error", message: `'${exprKey}' may only use condition ids, and, or, not and parentheses.` });
    return;
  }
  const ids = Object.keys(conds);
  const used = new Set(expr.split(/[\s()]+/).filter((t) => t && !["and", "or", "not"].includes(t)));
  for (const id of used) {
    if (!ids.includes(id)) {
      out.push({ line, severity: "error", message: `'${exprKey}' refers to '${id}', which is not in '${conditionsKey}'.` });
    }
  }
  const unused = ids.filter((id) => !used.has(id));
  if (unused.length) {
    out.push({ line, severity: "error", message: `'${exprKey}' does not use ${unused.map((id) => `'${id}'`).join(", ")} of '${conditionsKey}'.` });
  }
}

export function validatePipeline(text: string): PipelineDiagnostic[] {
  const out: PipelineDiagnostic[] = [];
  let doc: unknown;
  try {
    // An empty or comments-only file has no document, which js-yaml's load()
    // reports as an error
    if (yaml.loadAll(text, { schema: PYYAML_SCHEMA }).length === 0) return [];
    doc = yaml.load(text, { schema: PYYAML_SCHEMA });
  } catch (e) {
    const err = e as yaml.YAMLException;
    return [{ line: (err.mark?.line ?? 0) + 1, severity: "error", message: `YAML: ${err.reason ?? err.message}` }];
  }
  if (doc === undefined || doc === null) return [];
  if (!isMapping(doc)) {
    return [{ line: 1, severity: "error", message: "A pipeline must be a YAML mapping." }];
  }

  const find = new LineFinder(text);
  const topKeys = [...PIPELINE_TOP_LEVEL_KEYS] as string[];
  for (const key of Object.keys(doc)) {
    if (!topKeys.includes(key)) {
      out.push({
        line: find.topKey(key),
        severity: "error",
        message: `Unknown pipeline key '${key}'.${didYouMean(key, topKeys)}`,
      });
    }
  }
  if (doc.priority !== undefined && typeof doc.priority !== "number") {
    out.push({ line: find.topKey("priority"), severity: "error", message: "'priority' must be a number." });
  }

  const sections = [
    ["transformations", { ...PIPELINE_SCHEMA.transformations, ...BACKEND_TRANSFORMATIONS }, true],
    ["postprocessing", PIPELINE_SCHEMA.postprocessing, false],
    ["finalizers", PIPELINE_SCHEMA.finalizers, false],
  ] as const;

  for (const [section, registry, isTransformations] of sections) {
    const list = doc[section];
    if (list === undefined) continue;
    // `transformations:` with nothing under it is null, which pySigma rejects
    if (!Array.isArray(list)) {
      out.push({ line: find.topKey(section), severity: "error", message: `'${section}' must be a list.` });
      continue;
    }
    const starts = find.items(section);
    list.forEach((item, i) => {
      const from = starts[i] ?? find.topKey(section);
      const to = starts[i + 1] ?? Number.MAX_SAFE_INTEGER;
      const lineOf = (key: string) => find.key(key, from, to);
      const where = `${section === "finalizers" ? "Finalizer" : section === "postprocessing" ? "Postprocessing step" : "Transformation"} ${i + 1}`;
      if (!isMapping(item)) {
        out.push({ line: from, severity: "error", message: `${where} must be a mapping.` });
        return;
      }
      const type = item.type;
      if (typeof type !== "string") {
        out.push({ line: from, severity: "error", message: `${where} has no 'type'.` });
        return;
      }
      const block = registry[type];
      const names = Object.keys(registry);
      if (!block) {
        out.push({
          line: lineOf("type"),
          severity: "error",
          message: `Unknown ${section === "finalizers" ? "finalizer" : "transformation"} type '${type}'.${didYouMean(type, names)}`,
        });
        return;
      }
      const label = `'${type}'`;
      const extra = section === "finalizers" ? ["type"] : (ITEM_KEYS as readonly string[]);
      checkParams(item, block, extra, label, lineOf, out);

      if (section !== "finalizers") {
        for (const [key, schemaKey] of CONDITION_GROUPS) {
          if (section === "postprocessing" && key !== "rule_conditions") continue;
          const conds = item[key];
          if (conds === undefined) continue;
          const entries = Array.isArray(conds) ? conds : isMapping(conds) ? Object.values(conds) : null;
          if (!entries) {
            out.push({ line: lineOf(key), severity: "error", message: `'${key}' must be a list or a mapping.` });
            continue;
          }
          const condRegistry = PIPELINE_SCHEMA[schemaKey];
          for (const cond of entries) {
            if (!isMapping(cond) || typeof cond.type !== "string") {
              out.push({ line: lineOf(key), severity: "error", message: `Each of '${key}' needs a 'type'.` });
              continue;
            }
            const condBlock = condRegistry[cond.type];
            if (!condBlock) {
              out.push({
                line: lineOf(key),
                severity: "error",
                message: `Unknown condition type '${cond.type}' in '${key}'.${didYouMean(cond.type, Object.keys(condRegistry))}`,
              });
              continue;
            }
            checkParams(cond, condBlock, ["type"], `condition '${cond.type}'`, () => lineOf(key), out);
            if (isTransformations && !(RSIGMA_CONDITION_TYPES[key] as readonly string[]).includes(cond.type)) {
              out.push({
                line: lineOf(key),
                severity: "warning",
                message: `The sample-data evaluator does not support the '${cond.type}' condition. ${RSIGMA_NOTE}`,
              });
            }
          }
        }
        for (const [key] of CONDITION_GROUPS) {
          if (section === "postprocessing" && key !== "rule_conditions") continue;
          checkConditionExpression(item, key, lineOf, out);
        }
      }

      if (isTransformations) {
        const rsigmaKeys = RSIGMA_TRANSFORMATION_KEYS[type];
        if (!rsigmaKeys) {
          out.push({
            line: lineOf("type"),
            severity: "warning",
            message: `The sample-data evaluator does not support '${type}'. ${RSIGMA_NOTE}`,
          });
        } else {
          for (const key of Object.keys(item)) {
            if ((ITEM_KEYS as readonly string[]).includes(key) || rsigmaKeys.includes(key)) continue;
            if (!block.params.some((p) => p.name === key)) continue; // already an error
            out.push({
              line: lineOf(key),
              severity: "warning",
              message: `The sample-data evaluator does not support '${key}' on '${type}'. ${RSIGMA_NOTE}`,
            });
          }
        }
      }
    });
  }

  return out.sort((a, b) => a.line - b.line);
}
