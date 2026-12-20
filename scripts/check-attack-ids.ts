/**
 * Checks every ATT&CK technique ID in the docs against the current Enterprise
 * ATT&CK release: the `attack:` frontmatter of each page and the `attack.tNNNN`
 * tags inside code blocks (the Sigma rules). Prose is skipped, so a page can
 * show an invented tag as an example. Fails on IDs that don't exist or were
 * revoked or deprecated, and names the replacement for revoked ones.
 *
 *   bun scripts/check-attack-ids.ts [--github] [path/to/enterprise-attack.json]
 *
 * Without a path it downloads the release from mitre-attack/attack-stix-data.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json";
const PAGES = "src/docs/pages";

interface StixObject {
  id: string;
  type: string;
  name?: string;
  revoked?: boolean;
  x_mitre_deprecated?: boolean;
  x_mitre_version?: string;
  relationship_type?: string;
  source_ref?: string;
  target_ref?: string;
  external_references?: { source_name: string; external_id?: string }[];
}

export interface Technique {
  name: string;
  revoked: boolean;
  deprecated: boolean;
  replacedBy?: string;
}

/** Technique ID ("T1003.001") to its state in the release. */
export function techniqueIndex(objects: StixObject[]): Map<string, Technique> {
  const attackId = (o: StixObject) => o.external_references?.find((r) => r.source_name === "mitre-attack")?.external_id;
  const byStixId = new Map<string, string>();
  const index = new Map<string, Technique>();
  for (const o of objects) {
    if (o.type !== "attack-pattern") continue;
    const id = attackId(o);
    if (!id) continue;
    byStixId.set(o.id, id);
    index.set(id, { name: o.name ?? id, revoked: !!o.revoked, deprecated: !!o.x_mitre_deprecated });
  }
  for (const o of objects) {
    if (o.type !== "relationship" || o.relationship_type !== "revoked-by") continue;
    const from = byStixId.get(o.source_ref ?? "");
    const to = byStixId.get(o.target_ref ?? "");
    if (from && to) index.get(from)!.replacedBy = to;
  }
  return index;
}

/** Technique IDs a page uses, with the line each is on. */
export function pageTechniques(source: string): { id: string; line: number }[] {
  const found: { id: string; line: number }[] = [];
  const lines = source.split("\n");
  const fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(source);
  const fmLines = fm ? fm[0].split("\n").length : 0;
  let fence = "";
  lines.forEach((text, i) => {
    if (i < fmLines && text.startsWith("attack:")) {
      for (const m of text.matchAll(/T\d{4}(?:\.\d{3})?/g)) found.push({ id: m[0], line: i + 1 });
    }
    const f = /^\s*(```+|~~~+)/.exec(text);
    if (f) {
      if (!fence) fence = f[1][0];
      else if (f[1][0] === fence) fence = "";
      return;
    }
    if (i >= fmLines && fence) {
      for (const m of text.matchAll(/\battack\.(t\d{4}(?:\.\d{3})?)\b/gi)) found.push({ id: m[1].toUpperCase(), line: i + 1 });
    }
  });
  return found;
}

export function checkPages(files: Record<string, string>, index: Map<string, Technique>): string[] {
  const problems: string[] = [];
  for (const [file, source] of Object.entries(files)) {
    for (const { id, line } of pageTechniques(source)) {
      const t = index.get(id);
      if (!t) problems.push(`${file}:${line}: ${id} is not in Enterprise ATT&CK`);
      else if (t.revoked)
        problems.push(`${file}:${line}: ${id} (${t.name}) was revoked${t.replacedBy ? `, use ${t.replacedBy} (${index.get(t.replacedBy)?.name})` : ""}`);
      else if (t.deprecated) problems.push(`${file}:${line}: ${id} (${t.name}) is deprecated`);
    }
  }
  return problems;
}

function markdownFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? markdownFiles(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : [],
  );
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const github = args.includes("--github");
  const path = args.find((a) => !a.startsWith("--"));
  const bundle = path ? JSON.parse(readFileSync(path, "utf8")) : await (await fetch(STIX_URL)).json();
  const objects = bundle.objects as StixObject[];
  const version = objects.find((o) => o.type === "x-mitre-collection")?.x_mitre_version;
  const files = Object.fromEntries(markdownFiles(PAGES).map((f) => [f, readFileSync(f, "utf8")]));
  const problems = checkPages(files, techniqueIndex(objects));
  for (const p of problems) {
    if (github) {
      const [file, line, ...rest] = p.split(":");
      console.log(`::error file=${file},line=${line}::${rest.join(":").trim()}`);
    } else console.log(p);
  }
  console.log(`${problems.length} problem(s) in ${Object.keys(files).length} pages, checked against Enterprise ATT&CK ${version}.`);
  process.exit(problems.length ? 1 : 0);
}
