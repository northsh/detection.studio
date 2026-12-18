import { isMap, isScalar, isSeq, parseAllDocuments, parseDocument, type Document, type YAMLMap, type YAMLSeq } from "yaml";
import { pipelineAppliesTo } from "@/lib/pipelineScope";
import { LOGSOURCE_KEYS, ruleLogsource, stepAppliesToField, stepAppliesToRule } from "@/lib/ruleConditions";

/** File name of the pipeline quick renames go to, when none exists yet. */
export const RENAME_FILE = "field_renames";

interface PipelineFile {
  id: string;
  name: string;
  content: string;
}

export type RenamePlan = (
  /** A pipeline already renames the field for this rule: edit that entry. */
  | { kind: "existing"; fileId: string; key: string }
  /** Add the rename to a pipeline file. */
  | { kind: "update"; fileId: string; content: string; key: string }
  /** Start a rename pipeline. */
  | { kind: "create"; name: string; content: string; key: string }
) & {
  /** Which rules the rename applies to, for messages ("windows / process_creation rules"). */
  scope: string;
};

/** The rule the field belongs to (its parsed YAML) and the selected SIEM. */
export interface RenameContext {
  rule?: Record<string, unknown>;
  siem?: string;
}

/** Product first, as people say it ("windows process_creation"). */
const SCOPE_ORDER = ["product", "category", "service"] as const;

type Logsource = Partial<Record<(typeof LOGSOURCE_KEYS)[number], string>>;

/** Each field_name_mapping step in a pipeline document, with its mapping. */
function mappingSteps(doc: Document): { step: YAMLMap; mapping: YAMLMap }[] {
  const steps = doc.get("transformations");
  if (!isSeq(steps)) return [];
  return steps.items.flatMap((step) => {
    if (!isMap(step) || step.get("type") !== "field_name_mapping") return [];
    const mapping = step.get("mapping");
    return isMap(mapping) ? [{ step, mapping }] : [];
  });
}

/** The rule_conditions a quick rename uses for a rule: its logsource, if it has one. */
function scopeConditions(logsource: Logsource): Record<string, string>[] | undefined {
  if (!Object.keys(logsource).length) return undefined;
  const cond: Record<string, string> = { type: "logsource" };
  for (const key of SCOPE_ORDER) if (logsource[key]) cond[key] = logsource[key]!;
  return [cond];
}

/** Whether a step is scoped exactly like a quick rename for this logsource. */
function sameScope(step: YAMLMap, logsource: Logsource): boolean {
  const json = step.toJSON() as Record<string, unknown>;
  const others = ["field_name_conditions", "detection_item_conditions", "rule_cond_expr", "rule_cond_not"];
  if (others.some((key) => json[key] != null)) return false;
  const have = json.rule_conditions;
  if (!scopeConditions(logsource)) return have == null || (Array.isArray(have) && have.length === 0);
  if (!Array.isArray(have) || have.length !== 1) return false;
  const cond = have[0] as Record<string, unknown>;
  const keys = Object.keys(cond).filter((key) => key !== "type" && cond[key] != null);
  return (
    cond.type === "logsource" &&
    keys.length === Object.keys(logsource).length &&
    LOGSOURCE_KEYS.every((key) => (cond[key] ?? undefined) === logsource[key])
  );
}

function scopeParts(logsource: Logsource): string[] {
  return SCOPE_ORDER.flatMap((key) => (logsource[key] ? [logsource[key]!] : []));
}

function scopeLabel(logsource: Logsource): string {
  const parts = scopeParts(logsource);
  return parts.length ? `${parts.join(" / ")} rules` : "every rule";
}

/** A field_name_mapping step for the rule's logsource, with an empty mapping. */
function newStep(doc: Document, logsource: Logsource): YAMLMap {
  const base = ["rename", ...scopeParts(logsource)].join("_").replace(/[^A-Za-z0-9_]/g, "_");
  const steps = doc.get("transformations");
  const taken = new Set(isSeq(steps) ? steps.items.map((step) => (isMap(step) ? String(step.get("id")) : "")) : []);
  let id = base;
  for (let n = 2; taken.has(id); n++) id = `${base}_${n}`;
  const conditions = scopeConditions(logsource);
  return doc.createNode({
    id,
    type: "field_name_mapping",
    ...(conditions ? { rule_conditions: conditions } : {}),
    mapping: {},
  }) as YAMLMap;
}

/**
 * Plan a rename of a field. `field` is the rule's name for it and `output`
 * its name in the query, which differ when a pipeline already mapped it.
 *
 * Only pipelines that apply to the selected SIEM (allowed_backends), and
 * steps that certainly apply to this rule (rule_conditions) and field
 * (field_name_conditions), count: a field renamed only for other log sources
 * is not "already renamed" here. A new rename is scoped to the rule's
 * logsource, so renaming CommandLine in a process_creation rule leaves other
 * rules alone. It joins a step with that same scope (the quick-rename file's
 * first), keeping comments, or adds one. When the names differ, both are
 * mapped (sharing one value through a YAML anchor), so the rename applies
 * whichever runs first: this pipeline or the one that mapped it.
 */
export function planRename(
  pipelines: PipelineFile[],
  field: string,
  output: string,
  newName: string,
  context: RenameContext = {},
): RenamePlan {
  const rule = context.rule ?? {};
  const logsource = ruleLogsource(rule);
  const scope = scopeLabel(logsource);
  const names = [...new Set([field, output])];
  const parsed = pipelines
    .filter((file) => pipelineAppliesTo(file.content, context.siem))
    .map((file) => ({ file, doc: parseDocument(file.content) }));

  for (const { file, doc } of parsed) {
    for (const { step, mapping } of mappingSteps(doc)) {
      const json = step.toJSON();
      if (stepAppliesToRule(json, rule) !== true) continue;
      for (const name of names) {
        if (mapping.has(name) && stepAppliesToField(json, name) === true) {
          return { kind: "existing", fileId: file.id, key: name, scope };
        }
      }
    }
  }

  const usable = parsed.filter(({ doc }) => !doc.errors.length);
  const ordered = [
    ...usable.filter(({ file }) => file.name === RENAME_FILE),
    ...usable.filter(({ file }) => file.name !== RENAME_FILE),
  ];
  for (const { file, doc } of ordered) {
    const target = mappingSteps(doc).find(({ step }) => sameScope(step, logsource));
    if (target) {
      addEntries(doc, target.mapping, names, newName);
      return { kind: "update", fileId: file.id, content: doc.toString(), key: names[0], scope };
    }
  }

  // A new step in the quick-rename file, if there is one
  const renames = usable.find(({ file, doc }) => file.name === RENAME_FILE && isSeq(doc.get("transformations")));
  if (renames) {
    const steps = renames.doc.get("transformations") as YAMLSeq;
    steps.flow = false;
    const step = newStep(renames.doc, logsource);
    steps.add(step);
    addEntries(renames.doc, step.get("mapping") as YAMLMap, names, newName);
    return { kind: "update", fileId: renames.file.id, content: renames.doc.toString(), key: names[0], scope };
  }

  const doc = parseDocument(
    [
      "name: Field renames",
      "# Each step renames fields for the rules its rule_conditions match.",
      "# Add a line per field: rule_field: new_name",
      "priority: 100",
      "transformations: []",
      "",
    ].join("\n"),
  );
  const steps = doc.get("transformations") as YAMLSeq;
  steps.flow = false;
  const step = newStep(doc, logsource);
  steps.add(step);
  addEntries(doc, step.get("mapping") as YAMLMap, names, newName);
  // A file of that name may exist yet not apply (other backends, or broken)
  const taken = new Set(pipelines.map((file) => file.name));
  let name = RENAME_FILE;
  for (let n = 2; taken.has(name); n++) name = `${RENAME_FILE}_${n}`;
  return { kind: "create", name, content: doc.toString(), key: names[0], scope };
}

function addEntries(doc: Document, mapping: YAMLMap, names: string[], newName: string) {
  mapping.flow = false;
  const value = doc.createNode(newName);
  if (names.length > 1 && isScalar(value)) value.anchor = "renamed_" + names[0].replace(/[^A-Za-z0-9_]/g, "_");
  mapping.set(names[0], value);
  for (const name of names.slice(1)) mapping.set(name, doc.createAlias(value));
}

/** A rule file's first document as plain data ({} if it isn't a mapping). */
export function parseRule(content: string): Record<string, unknown> {
  try {
    const first = parseAllDocuments(content);
    const data = Array.isArray(first) ? first[0]?.toJSON() : undefined;
    return data && typeof data === "object" && !Array.isArray(data) ? data : {};
  } catch {
    return {};
  }
}

/** A first suggestion for a new field name: snake_case. */
export function suggestName(field: string): string {
  const last = field.split(".").pop() ?? field;
  const snake = last
    .replace(/^@/, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .toLowerCase();
  return snake === field ? `${snake}_renamed` : snake;
}
