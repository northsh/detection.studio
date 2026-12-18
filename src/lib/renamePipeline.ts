import { isMap, isScalar, isSeq, parseDocument, type Document, type YAMLMap } from "yaml";

/** File name of the pipeline quick renames go to, when none exists yet. */
export const RENAME_FILE = "field_renames";

interface PipelineFile {
  id: string;
  name: string;
  content: string;
}

export type RenamePlan =
  /** A pipeline already renames the field: edit that entry. */
  | { kind: "existing"; fileId: string; key: string }
  /** Add the rename to a pipeline that already renames fields. */
  | { kind: "update"; fileId: string; content: string; key: string }
  /** Start a rename pipeline. */
  | { kind: "create"; name: string; content: string; key: string };

/** The `mapping` of each field_name_mapping step in a pipeline document. */
function mappings(doc: Document): YAMLMap[] {
  const steps = doc.get("transformations");
  if (!isSeq(steps)) return [];
  return steps.items.flatMap((step) => {
    if (!isMap(step) || step.get("type") !== "field_name_mapping") return [];
    const mapping = step.get("mapping");
    return isMap(mapping) ? [mapping] : [];
  });
}

/**
 * Plan a rename of a field. `field` is the rule's name for it and `output`
 * its name in the query, which differ when a pipeline already mapped it.
 *
 * A field a workspace pipeline already renames is edited there. Otherwise the
 * rename joins an existing field-renaming pipeline (the quick-rename file
 * first), keeping its comments, or starts one. When the names differ, both are
 * mapped (sharing one value through a YAML anchor), so the rename applies
 * whichever runs first: this pipeline or the one that mapped it.
 */
export function planRename(pipelines: PipelineFile[], field: string, output: string, newName: string): RenamePlan {
  const names = [...new Set([field, output])];
  const parsed = pipelines.map((file) => ({ file, doc: parseDocument(file.content) }));

  for (const { file, doc } of parsed) {
    for (const mapping of mappings(doc)) {
      for (const name of names) {
        if (mapping.has(name)) return { kind: "existing", fileId: file.id, key: name };
      }
    }
  }

  const target =
    parsed.find(({ file, doc }) => file.name === RENAME_FILE && mappings(doc).length) ??
    parsed.find(({ doc }) => !doc.errors.length && mappings(doc).length);
  if (target) {
    const mapping = mappings(target.doc)[0];
    addEntries(target.doc, mapping, names, newName);
    return { kind: "update", fileId: target.file.id, content: target.doc.toString(), key: names[0] };
  }

  const doc = parseDocument(
    [
      "name: Field renames",
      "# Rename fields for every rule. Add a line per field: rule_field: new_name",
      "priority: 100",
      "transformations:",
      "  - id: field_renames",
      "    type: field_name_mapping",
      "    mapping: {}",
      "",
    ].join("\n"),
  );
  addEntries(doc, mappings(doc)[0], names, newName);
  return { kind: "create", name: RENAME_FILE, content: doc.toString(), key: names[0] };
}

function addEntries(doc: Document, mapping: YAMLMap, names: string[], newName: string) {
  mapping.flow = false;
  const value = doc.createNode(newName);
  if (names.length > 1 && isScalar(value)) value.anchor = "renamed_" + names[0].replace(/[^A-Za-z0-9_]/g, "_");
  mapping.set(names[0], value);
  for (const name of names.slice(1)) mapping.set(name, doc.createAlias(value));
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
