/** Rules with placeholders (`user|expand: '%admins%'`) need a pipeline that holds each list before they convert. */
import * as yaml from "js-yaml";
import type { FileItem } from "@/types/types";

export const PLACEHOLDERS_FILE = "placeholders";

// As pySigma reads them: any name between percent signs, unless a backslash escapes it
const PLACEHOLDER = /(?<!\\)%([^%\\]+)%/g;
const plain = (text: string) => (/^[A-Za-z_]\w*$/.test(text) ? text : JSON.stringify(text));

type Mapping = Record<string, unknown>;
const isMapping = (v: unknown): v is Mapping => typeof v === "object" && v !== null && !Array.isArray(v);

function documents(text: string): unknown[] {
  try {
    return yaml.loadAll(text);
  } catch {
    return [];
  }
}

/** The placeholders of a rule, each with the first field that uses it. */
export function placeholdersOf(rule: string): Map<string, string> {
  const found = new Map<string, string>();
  const walk = (node: unknown) => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (!isMapping(node)) return;
    for (const [key, value] of Object.entries(node)) {
      const [field, ...modifiers] = key.split("|");
      if (modifiers.includes("expand"))
        for (const text of [value].flat()) for (const [, name] of String(text).matchAll(PLACEHOLDER)) if (!found.has(name)) found.set(name, field);
      walk(value);
    }
  };
  for (const doc of documents(rule)) if (isMapping(doc)) walk(doc.detection);
  return found;
}

/** Whether these pipelines, which pySigma merges into one, already fill a placeholder. */
function fills(pipelines: string[]): (name: string) => boolean {
  const docs = pipelines.flatMap((p) => documents(p).slice(0, 1)).filter(isMapping);
  const vars = new Set(docs.flatMap((d) => (isMapping(d.vars) ? Object.keys(d.vars) : [])));
  const steps = docs.flatMap((d) => (Array.isArray(d.transformations) ? d.transformations.filter(isMapping) : []));
  return (name) =>
    steps.some((s) => {
      if (Array.isArray(s.include) && !s.include.includes(name)) return false;
      if (Array.isArray(s.exclude) && s.exclude.includes(name)) return false;
      return s.type === "value_placeholders" ? vars.has(name) : s.type === "wildcard_placeholders" || s.type === "query_expression_placeholders";
    });
}

// An empty list does not convert, so each list starts with a value that shows in the query as unfinished
const list = (names: Map<string, string>, indent = "  ") =>
  [...names].map(([name, field]) => `${indent}${plain(name)}: # ${field || "keywords"}\n${indent}  - ${plain(`REPLACE_${name}`)}\n`).join("");

/** The pipeline file for a rule that opens in a workspace of its own */
export function placeholderFiles(rule: string): { name: string; content: string; type: "pipeline" }[] {
  const plan = planPlaceholders(rule, []);
  return plan ? [{ name: plan.name, content: plan.content, type: "pipeline" }] : [];
}

const pipeline = (names: Map<string, string>) => `# Lists for rules with placeholders. Replace each REPLACE_ value with your own.
name: Placeholders
priority: 10
vars:
${list(names)}transformations:
  - id: fill_placeholders
    type: value_placeholders
`;

export interface PlaceholderPlan {
  /** The file to change, or null to add one */
  fileId: string | null;
  name: string;
  content: string;
}

/**
 * The pipeline file that lets a rule with placeholders convert, or null when
 * nothing is missing. Lists the workspace has are left as they are, and new
 * ones go into the file an earlier import made, whose text is kept.
 */
export function planPlaceholders(rule: string, files: FileItem[], applies: (pipeline: string) => boolean = () => true): PlaceholderPlan | null {
  const wanted = placeholdersOf(rule);
  if (!wanted.size) return null;
  const pipelines = files.filter((f) => f.type === "pipeline");
  const missing = (texts: string[]) => {
    const filled = fills(texts);
    return new Map([...wanted].filter(([name]) => !filled(name)));
  };
  const active = pipelines.filter((f) => !f.off && applies(f.content)).map((f) => f.content);
  if (!missing(active).size) return null;

  const made = pipelines.find((f) => f.name === PLACEHOLDERS_FILE && applies(f.content));
  if (made) {
    // It may be turned off, and hold the lists already
    const names = missing([...active, made.content]);
    const content = made.content.replace(/^vars:[ \t]*(?:#.*)?\r?\n(?=(?:[ \t]*(?:#.*)?\r?\n)*([ \t]+)[^\s#])/m, (line, indent) => line + list(names, indent));
    if (!missing([...active, content]).size) return { fileId: made.id, name: made.name, content };
  }
  let name = PLACEHOLDERS_FILE;
  for (let n = 2; pipelines.some((f) => f.name === name); n++) name = `${PLACEHOLDERS_FILE}_${n}`;
  return { fileId: null, name, content: pipeline(missing(active)) };
}
