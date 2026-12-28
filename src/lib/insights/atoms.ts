/** What a rule looks for, as field and value pairs, so rules can be compared with each other */

export interface Atom {
  /** Without its modifiers. Empty for a keyword */
  field: string;
  value: string;
}

export interface RuleFacts {
  fields: string[];
  values: string[];
  /** For each rule of the index: field and value ids, in turn */
  rules: number[][];
}

/** Values are compared without case, wildcards at the ends or length beyond this */
const LENGTH = 80;
const norm = (value: unknown) =>
  String(value)
    .toLowerCase()
    .replace(/^\*+|\*+$/g, "")
    .slice(0, LENGTH);

export function ruleAtoms(detection: unknown): Atom[] {
  const found = new Map<string, Atom>();
  const add = (field: string, value: unknown) => {
    // `fieldref` names a field and `null` asks for its absence: both say little about what is looked for
    const text = norm(value);
    if (value === null || text === "") return;
    found.set(`${field}\0${text}`, { field, value: text });
  };
  const walk = (node: unknown) => {
    if (Array.isArray(node)) node.forEach(walk);
    else if (node && typeof node === "object") {
      for (const [key, value] of Object.entries(node)) {
        const field = key.split("|")[0];
        for (const v of Array.isArray(value) ? value : [value]) {
          if (v && typeof v === "object") walk(v);
          else add(field, v);
        }
      }
    } else if (node !== undefined) add("", node);
  };
  if (detection && typeof detection === "object") {
    for (const [name, node] of Object.entries(detection)) if (name !== "condition" && name !== "timeframe") walk(node);
  }
  return [...found.values()];
}

/** Every field a rule reads, null checks included */
export function ruleFields(detection: unknown): string[] {
  const fields = new Set<string>();
  const walk = (node: unknown) => {
    if (Array.isArray(node)) node.forEach(walk);
    else if (node && typeof node === "object")
      for (const [key, value] of Object.entries(node)) {
        const field = key.split("|")[0];
        if (field) fields.add(field);
        for (const v of Array.isArray(value) ? value : [value]) if (v && typeof v === "object") walk(v);
      }
  };
  if (detection && typeof detection === "object") {
    for (const [name, node] of Object.entries(detection)) if (name !== "condition" && name !== "timeframe") walk(node);
  }
  return [...fields];
}
