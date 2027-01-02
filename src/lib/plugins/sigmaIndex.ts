/**
 * Reads a SigmaHQ checkout, Labs' own rules (public/labs-rules, see
 * scripts/import-labs.py) and the publishers in ruleSources.ts into the
 * files the site fetches:
 *
 *   sigma-rules-index.json   what the rule browser lists, SigmaHQ's rules first
 *   sigma-rules-facts.json   the fields and values each SigmaHQ rule looks for,
 *                            which the Studio compares a rule with
 *   rule-licenses/           the license each publisher gives its rules
 *
 * Used by the Vite plugin locally and by scripts/generate-sigma-index.ts in CI.
 */
import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";
import { existsSync, readdirSync } from "node:fs";
import { copyFile, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import * as yaml from "js-yaml";
import { ruleAtoms, type RuleFacts } from "../insights/atoms.ts";
import { RULE_SOURCES, SIGMAHQ_DIRS, type RuleSource } from "../ruleSources.ts";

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

/** A rule, or the correlation in the same file that raises the alert, with the log its rule reads */
function readRule(text: string): any {
  const docs = (yaml.loadAll(text) as any[]).filter((d) => d && typeof d === "object" && !Array.isArray(d));
  const correlation = docs.find((d) => d.correlation);
  return correlation ? { ...docs.find((d) => d.logsource), ...correlation } : docs[0];
}

async function readRules(root: string, prefix: string, ignore?: (where: string) => boolean) {
  const files = (await readdir(root, { recursive: true }))
    .map(String)
    .filter((f) => /\.ya?ml$/.test(f) && !f.split(path.sep).some((part) => part.startsWith(".")))
    .sort();
  const rules: { where: string; rule: any }[] = [];
  for (const file of files) {
    const where = path.posix.join(prefix, file.split(path.sep).join("/"));
    if (ignore?.(where)) continue;
    try {
      const rule = readRule(await readFile(path.join(root, file), "utf8"));
      if (rule?.title && rule.logsource) rules.push({ where, rule });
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

const run = promisify(execFile);
const checkout = (dir: string, source: RuleSource) => path.join(dir, `${source.id}-${source.ref.slice(0, 12)}`);

/** Gets each publisher's rules at its commit. One that cannot be reached is left out, and the build goes on */
export async function fetchRuleSources(dir: string) {
  await mkdir(dir, { recursive: true });
  await Promise.all(
    RULE_SOURCES.map(async (source) => {
      const to = checkout(dir, source);
      if (existsSync(path.join(to, "LICENSE"))) return;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          await rm(to, { recursive: true, force: true });
          await run("git", ["init", "-q", to]);
          await run("git", ["-C", to, "fetch", "-q", "--depth", "1", `https://github.com/${source.repo}.git`, source.ref]);
          // Files only: a link in somebody else's repository could point anywhere on this machine
          await run("git", ["-C", to, "-c", "core.symlinks=false", "checkout", "-q", "FETCH_HEAD"]);
          return;
        } catch (error) {
          if (attempt === 3) console.log(`::warning::The rule browser goes without ${source.name}'s rules: ${String(error).split("\n")[0]}`);
          else await new Promise((done) => setTimeout(done, attempt * 2000));
        }
      }
      await rm(to, { recursive: true, force: true });
    }),
  );
}

/** Publishers write levels, dates and tags their own way. The browser groups by SigmaHQ's */
const tidy = (rule: any) => ({
  ...rule,
  level: String(rule.level ?? "").toLowerCase(),
  status: String(rule.status ?? "").toLowerCase(),
  tags: (Array.isArray(rule.tags) ? rule.tags : []).map((t: unknown) => String(t).toLowerCase().replaceAll("_", "-")),
  logsource: { ...rule.logsource, ...(rule.logsource.product && { product: String(rule.logsource.product).toLowerCase() }) },
  // Events to test on come from SigmaHQ's repository, by a path in it
  regression_tests_path: undefined,
});

export async function buildSigmaIndex(repo: string, publicDir = "public", sourcesDir?: string) {
  const recorded = await recordings(path.join(publicDir, "labs"));

  const rules: Record<string, unknown>[] = [];
  const facts: RuleFacts = { fields: [], values: [], rules: [] };
  const known = { fields: new Map<string, number>(), values: new Map<string, number>() };
  const idOf = (list: "fields" | "values", text: string) => {
    let id = known[list].get(text);
    if (id === undefined) {
      known[list].set(text, (id = facts[list].length));
      facts[list].push(text);
    }
    return id;
  };

  for (const dir of Object.keys(SIGMAHQ_DIRS)) {
    if (!existsSync(path.join(repo, dir))) continue;
    for (const { where, rule } of await readRules(path.join(repo, dir), dir)) {
      rules.push(entry(where, rule, recorded.get(where)));
      // The facts line up with the index, rule by rule. They say what is usual, which the other folders are not
      if (dir !== "rules") continue;
      facts.rules.push(ruleAtoms(rule.detection).flatMap((a) => [idOf("fields", a.field), idOf("values", a.value)]));
    }
  }

  const own = path.join(publicDir, LABS_RULES);
  if (existsSync(own)) {
    const fired = new Set<string>(JSON.parse(await readFile(path.join(own, "fired.json"), "utf8")));
    for (const { where, rule } of await readRules(own, LABS_RULES))
      rules.push({ ...entry(where, rule, recorded.get(where)), source: "labs", fired: fired.has(where.slice(LABS_RULES.length + 1)) });
  }

  // Publishers also give rules to SigmaHQ, some under a new id. The copy there is the one people maintain
  const ids = new Set(rules.map((r) => r.id));
  const titles = new Set(rules.filter((r) => !r.source).map((r) => String(r.title).toLowerCase()));
  for (const source of sourcesDir ? RULE_SOURCES : []) {
    const root = checkout(sourcesDir!, source);
    if (!existsSync(root)) continue;
    const skip = new Set(source.skip);
    const excluded = (where: string) => source.exclude?.some((dir) => where === dir || where.startsWith(`${dir}/`)) ?? false;
    for (const dir of source.dirs) {
      for (const { where, rule } of await readRules(path.join(root, dir), dir, (where) => skip.has(where) || excluded(where))) {
        if (ids.has(rule.id) || titles.has(String(rule.title).toLowerCase())) continue;
        ids.add(rule.id);
        rules.push({ ...entry(`${source.id}/${where}`, tidy(rule)), source: source.id });
      }
    }
  }
  return { rules, facts };
}

export async function writeSigmaIndex(repo: string, outDir = "public", sourcesDir = path.resolve(".rule-sources")) {
  await fetchRuleSources(sourcesDir);
  const { rules, facts } = await buildSigmaIndex(repo, "public", sourcesDir);
  await mkdir(path.join(outDir, "rule-licenses"), { recursive: true });
  for (const source of RULE_SOURCES) {
    const license = path.join(checkout(sourcesDir, source), source.licenseFile ?? "LICENSE");
    if (existsSync(license)) await copyFile(license, path.join(outDir, "rule-licenses", `${source.id}.txt`));
  }
  await writeFile(path.join(outDir, "sigma-rules-index.json"), JSON.stringify(rules));
  await writeFile(path.join(outDir, "sigma-rules-facts.json"), JSON.stringify(facts));
  return rules.length;
}
