/**
 * Packs SigmaHQ's Linux rules (.sigma-repo/rules/linux) into one file for the
 * lab, which evaluates them against the guest's events:
 * public/lab/sigmahq-linux.json. Run after the SigmaHQ repository is cloned.
 */
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";

const repo = ".sigma-repo";
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".yml") ? [join(dir, e.name)] : []));

const rules = files(join(repo, "rules/linux"))
  .sort()
  .map((file) => ({ path: relative(repo, file), yaml: readFileSync(file, "utf8").trim() }));

mkdirSync("public/lab", { recursive: true });
writeFileSync("public/lab/sigmahq-linux.json", JSON.stringify({ source: "SigmaHQ/sigma, rules/linux", rules }));
console.log(`Packed ${rules.length} SigmaHQ Linux rules`);
