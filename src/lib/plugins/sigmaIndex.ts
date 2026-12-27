/**
 * Reads a SigmaHQ checkout and Labs' own rules (public/labs-rules, see
 * scripts/import-labs-rules.py) into the two files the site fetches:
 *
 *   sigma-rules-index.json   what the rule browser lists, SigmaHQ's rules first
 *   sigma-rules-facts.json   the fields and values each SigmaHQ rule looks for,
 *                            which the Studio compares a rule with
 *
 * Used by the Vite plugin locally and by scripts/generate-sigma-index.ts in CI.
 */
import path from "node:path";
import { existsSync, readdirSync } from "node:fs";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import * as yaml from "js-yaml";
import { ruleAtoms, type RuleFacts } from "../insights/atoms.ts";

/** Where Labs' own rules are in public/, and how their paths begin in the index */
const LABS_RULES = "labs-rules";

/** Labs tests that set a rule off by themselves, by the rule's path in the index */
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
        if (!rule || hit.shared?.length || hit.own) continue;
        const where = rule.source === "labs" ? rule.path.replace(/^rules/, LABS_RULES) : rule.path;
        found.set(where, (found.get(where) ?? new Set()).add(test));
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

async function readRules(root: string, prefix: string) {
  const files = (await readdir(root, { recursive: true }))
    .map(String)
    .filter((f) => /\.ya?ml$/.test(f))
    .sort();
  const rules: { where: string; rule: any }[] = [];
  for (const file of files) {
    try {
      const rule = yaml.load(await readFile(path.join(root, file), "utf8"));
      if (rule && typeof rule === "object" && !Array.isArray(rule)) rules.push({ where: path.posix.join(prefix, file.split(path.sep).join("/")), rule });
    } catch (error) {
      console.error(`Error processing rule file ${file}:`, error);
    }
  }
  return rules;
}

/** What the rule browser lists about a rule */
function entry(where: string, rule: any, labs?: string[]) {
  const { definition: _definition, ...logsource } = rule.logsource ?? {};
  return {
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
  };
}

export async function buildSigmaIndex(repo: string, publicDir = "public") {
  const recorded = await recordings(path.join(publicDir, "labs"));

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

  for (const { where, rule } of await readRules(path.join(repo, "rules"), "rules")) {
    rules.push(entry(where, rule, recorded.get(where)));
    // The facts line up with the index, rule by rule
    facts.rules.push(ruleAtoms(rule.detection).flatMap((a) => [idOf("fields", a.field), idOf("values", a.value)]));
  }

  const own = path.join(publicDir, LABS_RULES);
  if (existsSync(own)) {
    const fired = new Set<string>(JSON.parse(await readFile(path.join(own, "fired.json"), "utf8")));
    for (const { where, rule } of await readRules(own, LABS_RULES))
      rules.push({ ...entry(where, rule, recorded.get(where)), source: "labs", fired: fired.has(where.slice(LABS_RULES.length + 1)) });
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
