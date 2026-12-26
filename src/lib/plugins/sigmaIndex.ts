/**
 * Reads a SigmaHQ checkout into the two files the site fetches:
 *
 *   sigma-rules-index.json   what the rule browser lists
 *   sigma-rules-facts.json   the fields and values each rule looks for, which
 *                            the Studio compares a rule with
 *
 * Used by the Vite plugin locally and by scripts/generate-sigma-index.ts in CI.
 */
import path from "node:path";
import { existsSync, readdirSync } from "node:fs";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import * as yaml from "js-yaml";
import { ruleAtoms, type RuleFacts } from "../insights/atoms.ts";

/** Labs tests that set a SigmaHQ rule off by themselves, by the rule's path */
async function recordings(labsDir: string): Promise<Map<string, string[]>> {
  const found = new Map<string, Set<string>>();
  const dir = path.join(labsDir, "techniques");
  if (!existsSync(dir)) return new Map();
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".json"))) {
    const technique = JSON.parse(await readFile(path.join(dir, file), "utf8"));
    for (const [test, detail] of Object.entries<any>(technique.tests)) {
      for (const hit of detail.rules) {
        const rule = technique.rules[hit.id];
        // Other tests that ran in the same recording can have caused a shared match
        if (rule?.source !== "sigmahq" || hit.shared?.length || hit.own) continue;
        found.set(rule.path, (found.get(rule.path) ?? new Set()).add(test));
      }
    }
  }
  return new Map([...found].map(([rule, tests]) => [rule, [...tests].sort((a, b) => a.localeCompare(b, "en", { numeric: true }))]));
}

/** js-yaml reads an unquoted 2024-05-01 as a date */
const day = (value: unknown): string => {
  const text = value instanceof Date ? value.toISOString() : String(value ?? "");
  return /^\d{4}[-/]\d\d[-/]\d\d/.exec(text)?.[0].replaceAll("/", "-") ?? "";
};

export async function buildSigmaIndex(repo: string, labsDir = "public/labs") {
  const recorded = await recordings(labsDir);
  const root = path.join(repo, "rules");
  const files = (await readdir(root, { recursive: true }))
    .map(String)
    .filter((f) => /\.ya?ml$/.test(f))
    .sort();

  const rules: Record<string, unknown>[] = [];
  const facts: RuleFacts = { fields: [], values: [], rules: [] };
  const ids = { fields: new Map<string, number>(), values: new Map<string, number>() };
  const idOf = (list: "fields" | "values", text: string) => {
    let id = ids[list].get(text);
    if (id === undefined) {
      ids[list].set(text, (id = facts[list].length));
      facts[list].push(text);
    }
    return id;
  };

  for (const file of files) {
    let rule: any;
    try {
      rule = yaml.load(await readFile(path.join(root, file), "utf8"));
    } catch (error) {
      console.error(`Error processing rule file ${file}:`, error);
      continue;
    }
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) continue;
    const where = path.posix.join("rules", file.split(path.sep).join("/"));
    const { definition: _definition, ...logsource } = rule.logsource ?? {};
    const labs = recorded.get(where);
    rules.push({
      id: rule.id || "",
      title: rule.title || "",
      description: rule.description || "",
      status: rule.status || "",
      author: rule.author || "",
      date: day(rule.date),
      modified: day(rule.modified) || day(rule.date),
      tags: rule.tags || [],
      level: rule.level || "",
      path: where,
      logsource,
      ...(rule.regression_tests_path && { regression_tests_path: rule.regression_tests_path }),
      ...(labs && { labs }),
    });
    // The facts line up with the index, rule by rule
    facts.rules.push(ruleAtoms(rule.detection).flatMap((a) => [idOf("fields", a.field), idOf("values", a.value)]));
  }
  return { rules, facts };
}

export async function writeSigmaIndex(repo: string, outDir = "public") {
  const { rules, facts } = await buildSigmaIndex(repo);
  await mkdir(outDir, { recursive: true });
  await writeFile(path.join(outDir, "sigma-rules-index.json"), JSON.stringify(rules));
  await writeFile(path.join(outDir, "sigma-rules-facts.json"), JSON.stringify(facts));
  return rules.length;
}
