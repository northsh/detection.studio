/**
 * Problems across the files of a workspace: each file on its own, then what
 * the files say about each other. Pure, and cached by a file's text, so a key
 * press checks one file again and not the whole folder.
 */
import * as yaml from "js-yaml";
import { isCollection, isMap, isSeq, LineCounter, parseAllDocuments, type Node } from "yaml";
import { parseVm, testScenario } from "@/lib/lab/files";
import { inspectRules, type RuleFacts } from "@/lib/sigma/autocomplete/validateRule";
import { validatePipeline } from "@/lib/sigma/validatePipeline";
import type { FileType } from "@/types/types";

export interface ProblemFile {
  /** Tells apart files that share a path, such as two unsaved ones */
  key: string;
  path: string;
  type: FileType;
  text: string;
}

export interface Problem {
  key: string;
  path: string;
  line: number;
  /** error: the file does not convert. warning: it does, and is probably not what was meant. */
  severity: "error" | "warning";
  code: string;
  message: string;
}

type YamlPath = (string | number)[];
type Found = Omit<Problem, "key" | "path">;
interface Checked {
  text: string;
  type: FileType;
  found: Found[];
  rules: RuleFacts[];
}

/** The line of a key or list item, or of the closest thing above it that exists */
export function lineOf(text: string, document: number, path: YamlPath): number {
  const lines = new LineCounter();
  const docs = parseAllDocuments(text, { lineCounter: lines, merge: true, strict: false, uniqueKeys: false });
  // inspectRules counts mappings only: a file with anything else has one error, on a line it knows
  const doc = (Array.isArray(docs) ? docs : []).filter((d) => isMap(d.contents))[document];
  let node = doc?.contents as Node | null | undefined;
  let offset = node?.range?.[0] ?? 0;
  for (const step of path) {
    if (!isCollection(node)) break;
    const pair = isMap(node) ? node.items.find((i) => String((i.key as { value?: unknown } | null)?.value) === String(step)) : undefined;
    const item = isSeq(node) ? (node.items[Number(step)] as Node | undefined) : undefined;
    const at = ((pair?.key as Node | undefined) ?? item)?.range?.[0];
    if (at === undefined) break;
    offset = at;
    node = (pair ? pair.value : item) as Node | null;
  }
  return lines.linePos(offset).line;
}

function checkFile({ type, text }: ProblemFile): Checked {
  const checked: Checked = { text, type, found: [], rules: [] };
  if (type === "pipeline") {
    checked.found = validatePipeline(text).map((d) => ({ ...d, code: "pipeline" }));
  } else if (type === "test" || type === "vm") {
    try {
      if (type === "vm") parseVm(text);
      else testScenario("test", text, "");
    } catch (e) {
      const { reason, mark, message } = e as yaml.YAMLException;
      checked.found = [
        {
          line: (mark?.line ?? 0) + 1,
          severity: "error",
          code: reason ? "yaml" : "lab-file",
          message: reason ? `YAML parsing error: ${reason}` : message.replace(/^test(?: test)?: /, ""),
        },
      ];
    }
  } else {
    const { issues, rules } = inspectRules(text);
    checked.rules = rules;
    checked.found = issues.map(({ severity, code, message, document, path, line }) => ({
      line: line ?? lineOf(text, document, path),
      severity,
      code,
      message,
    }));
  }
  return checked;
}

/** pySigma compares ids as UUIDs, so their case does not count */
const isId = (s: string) => /^[0-9a-f-]{32,36}$/i.test(s);
const sameRef = (s: string) => (isId(s) ? s.toLowerCase() : s);

/** `filter` applies to a rule when every part it sets is equal in the rule */
const covers = (filter: Record<string, unknown>, rule: Record<string, unknown>) =>
  ["category", "product", "service"].every((k) => filter[k] === undefined || filter[k] === null || filter[k] === rule[k]);

function checkTogether(files: { file: ProblemFile; checked: Checked }[]): Problem[] {
  const out: Problem[] = [];
  const all = files.flatMap(({ file, checked }) => checked.rules.map((rule) => ({ file, rule })));
  const add = (file: ProblemFile, rule: RuleFacts, path: YamlPath, severity: Problem["severity"], code: string, message: string) =>
    out.push({ key: file.key, path: file.path, line: lineOf(file.text, rule.document, path), severity, code, message });

  const byRef = new Map<string, { file: ProblemFile; rule: RuleFacts }>();
  for (const what of ["id", "name"] as const) {
    const holders = new Map<string, typeof all>();
    for (const r of all) {
      const value = r.rule[what];
      if (value) holders.set(sameRef(value), [...(holders.get(sameRef(value)) ?? []), r]);
    }
    for (const [value, same] of holders) {
      // Filters are never referred to
      const target = same.find((r) => r.rule.kind !== "filter");
      if (target && !byRef.has(value)) byRef.set(value, target);
      if (same.length < 2) continue;
      for (const r of same) {
        const others = [...new Set(same.filter((o) => o !== r).map((o) => (o.file.key === r.file.key ? "this file" : o.file.path)))];
        const where = others.length > 2 ? `${others.length} other files, such as ${others[0]}` : others.join(" and ");
        add(r.file, r.rule, [what], "warning", `duplicate-${what}`, `The ${what} is also used in ${where}`);
      }
    }
  }

  for (const { file, rule } of all) {
    const targets = rule.refs.map((r) => ({ ...r, target: byRef.get(sameRef(r.ref))?.rule }));
    for (const { ref, path, target } of targets) {
      if (rule.kind === "correlation" && !target) add(file, rule, path, "error", "missing-rule", `No rule here has the id or name '${ref}'`);
      if (rule.kind !== "filter") continue;
      const name = target?.title ? `'${target.title}'` : `'${ref}'`;
      if (!target) add(file, rule, path, "warning", "missing-rule", `No rule here has the id or name '${ref}', so the filter changes nothing for it`);
      else if (target.kind === "correlation") {
        add(file, rule, path, "warning", "filter-target", `${name} is a correlation, which filters leave alone. Name the rules it counts`);
      } else if (rule.logsource && target.logsource && !covers(rule.logsource, target.logsource)) {
        add(file, rule, path, "warning", "filter-target", `The filter's logsource differs from the one of ${name}, so it does not apply`);
      }
    }
  }
  return out;
}

const byName = new Intl.Collator("en", { numeric: true, sensitivity: "base" }).compare;

/**
 * A checker that remembers the files it has seen. A new call ends the one
 * before it, which then resolves to null.
 */
export function createChecker(pause: () => Promise<unknown> = () => new Promise((r) => setTimeout(r))) {
  let seen = new Map<string, Checked>();
  let turn = 0;
  return async (files: ProblemFile[]): Promise<Problem[] | null> => {
    const mine = ++turn;
    const next = new Map<string, Checked>();
    let since = performance.now();
    for (const file of files) {
      const known = seen.get(file.key);
      const checked = known && known.text === file.text && known.type === file.type ? known : checkFile(file);
      next.set(file.key, checked);
      if (checked !== known) seen.set(file.key, checked);
      if (performance.now() - since < 16) continue;
      await pause();
      if (mine !== turn) return null;
      since = performance.now();
    }
    seen = next;
    const pairs = files.map((file) => ({ file, checked: next.get(file.key)! }));
    const problems = [...pairs.flatMap(({ file, checked }) => checked.found.map((f) => ({ key: file.key, path: file.path, ...f }))), ...checkTogether(pairs)];
    return problems.sort((a, b) => byName(a.path, b.path) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0) || a.line - b.line);
  };
}
