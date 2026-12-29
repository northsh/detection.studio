#!/usr/bin/env bun
/**
 * Runs dslop (https://github.com/aaazzam/dslop, `pip install dslop`) over the docs prose.
 *
 * dslop reads files as plain text, so it would flag `--` in a `git diff` command or the
 * dash characters listed on the windash page. This script writes a copy of each page with
 * code, tables, HTML and component tags, link targets, frontmatter and `<!-- vale off -->`
 * blocks blanked out, keeping every line in place, runs dslop on the copies with
 * `dslop.toml`, and reports the findings against the real files.
 *
 * Usage: bun scripts/dslop-docs.ts [--github]
 * Set DSLOP to the dslop binary if it is not on PATH. Exits 1 on any finding.
 */
import { Glob } from "bun";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

/** Terminal colour codes in dslop's output (ESC [ ... m) */
const ANSI_COLOUR = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");

const ROOT = join(import.meta.dir, "..");
const blankRun = (s: string) => s.replace(/[^\n]/g, " ");

/** Blank everything that is not running prose, without moving any line. */
export function proseOnly(md: string): string {
  let text = md;
  text = text.replace(/^---\n[\s\S]*?\n---\n/, blankRun);
  // A folded answer ("> [!SUCCESS]- Show the fixed rule") is the page's own prose, moved into a
  // callout so it stays hidden: read it as plain paragraphs, without the quote markers
  text = text.replace(/^>[ \t]*\[![A-Z]+\][-+].*(?:\n>.*)*/gm, (block) =>
    block
      .split("\n")
      .map((line, i) => (i === 0 ? blankRun(line) : line.replace(/^>[ \t]?/, (m) => " ".repeat(m.length))))
      .join("\n"),
  );
  text = text.replace(/<!--\s*vale off\s*-->[\s\S]*?(<!--\s*vale on\s*-->|$)/g, blankRun);
  text = text.replace(/^([ \t]*(?:>[ \t]*)*)(`{3,}|~{3,})[^\n]*\n[\s\S]*?^\1\2[ \t]*$/gm, blankRun);
  text = text.replace(/<!--[\s\S]*?-->/g, blankRun);
  text = text.replace(/^[ \t]*\|.*$/gm, blankRun);
  // List items are steps, not paragraphs: short "Page summary" points are allowed, and Vale
  // still checks their wording.
  text = text.replace(/^[ \t]*(?:>[ \t]*)*(?:[-*+]|\d+\.)[ \t].*$/gm, blankRun);
  text = text.replace(/^[ \t]*>[ \t]*\[![A-Z]+\].*$/gm, blankRun);
  text = text.replace(/<\/?[A-Za-z][^<>]*>/g, blankRun);
  text = text.replace(/`[^`\n]+`/g, (m) => "x" + " ".repeat(m.length - 1));
  text = text.replace(/\]\([^)\s]*\)/g, (m) => "]" + " ".repeat(m.length - 1));
  text = text.replace(/^#{1,6} .*$/gm, blankRun);
  return text;
}

/** Metric floors from dslop.toml's [metrics] table (a number, or false to skip). */
function metricFloors(toml: string): Record<string, number> {
  const section = /^\[metrics\]\n([\s\S]*?)(?=^\[|$(?![\s\S]))/m.exec(toml)?.[1] ?? "";
  const floors: Record<string, number> = {};
  for (const m of section.matchAll(/^([a-z-]+)\s*=\s*(?:\{[^}]*threshold\s*=\s*)?([0-9.-]+)/gm)) floors[m[1]] = Number(m[2]);
  return floors;
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const github = args.includes("--github");
  const showScores = args.includes("--scores");
  const only = args.filter((a) => !a.startsWith("--"));
  const toml = readFileSync(join(ROOT, "scripts/dslop.toml"), "utf8");
  const floors = metricFloors(toml);
  // Run the metrics with an unreachable floor so dslop reports every page's score,
  // then compare against dslop.toml's floors here.
  const reportAll = toml.replace(/^\[metrics\][\s\S]*$/m, (section) => section.replace(/^([a-z-]+\s*=\s*(?:\{[^}]*threshold\s*=\s*)?)[0-9.-]+/gm, "$11000.0"));
  const out = mkdtempSync(join(tmpdir(), "dslop-"));
  writeFileSync(join(out, "dslop.toml"), reportAll);
  const files = only.length ? only : [...new Glob("src/docs/pages/**/*.md").scanSync({ cwd: ROOT })];
  for (const file of files) {
    const dest = join(out, file);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, proseOnly(readFileSync(join(ROOT, file), "utf8")));
  }
  // dslop breaks ties in its top-word list at random, so word-freq-dispersion moves
  // between runs on the same text. Run it a few times and keep each page's best score.
  const runOnce = () => {
    const run = Bun.spawnSync([process.env.DSLOP ?? "dslop", "--config", join(out, "dslop.toml"), join(out, "src")], {
      env: { ...process.env, NO_COLOR: "1" },
    });
    const text = (run.stdout.toString() + run.stderr.toString()).replace(ANSI_COLOUR, "");
    if (run.exitCode !== 0 && !/violation/.test(text)) {
      console.error(text);
      process.exit(2);
    }
    return text;
  };
  const runs = Array.from({ length: 5 }, runOnce);
  const metricLine = /^(\s*)(\S+\.md)\s+([a-z-]+)=(-?[0-9.]+)/;
  const best = new Map<string, number>();
  for (const text of runs)
    for (const line of text.split("\n")) {
      const m = metricLine.exec(line);
      if (m) best.set(`${m[2]} ${m[3]}`, Math.max(best.get(`${m[2]} ${m[3]}`) ?? -Infinity, Number(m[4])));
    }
  const output = runs[0]
    .split("\n")
    .map((line) => {
      const m = metricLine.exec(line);
      return m ? `${m[1]}${m[2]} ${m[3]}=${best.get(`${m[2]} ${m[3]}`)}` : line;
    })
    .join("\n");
  const rel = (path: string) => (path.startsWith(out) ? path.slice(out.length + 1) : path);
  const report = (file: string, row: string, col: string, title: string, message: string) =>
    console.log(github ? `::error file=${file},line=${row},col=${col},title=dslop ${title}::${message}` : `${file}:${row}:${col} ${title}: ${message}`);
  let findings = 0;
  for (const line of output.split("\n")) {
    const pattern = /^\s*(\S+):(\d+):(\d+)\s+(\S+)/.exec(line);
    if (pattern) {
      const [, path, row, col, rule] = pattern;
      findings++;
      report(rel(path), row, col, rule, `dslop flags this as ${rule} (see scripts/dslop.toml)`);
      continue;
    }
    const metric = /^\s*(\S+\.md)\s+([a-z-]+)=(-?[0-9.]+)/.exec(line);
    if (!metric) continue;
    const [, path, name, value] = metric;
    const score = Number(value);
    const floor = floors[name];
    if (showScores) console.log(`${rel(path)} ${name}=${score.toFixed(2)} (floor ${floor})`);
    if (floor !== undefined && score < floor) {
      findings++;
      report(
        rel(path),
        "1",
        "1",
        name,
        `${name} is ${score.toFixed(2)}, below the floor of ${floor} in scripts/dslop.toml. Vary sentence length within paragraphs, and keep each term in the sections about it.`,
      );
    }
  }
  console.log(`${findings} dslop finding(s) in docs prose.`);
  process.exit(findings ? 1 : 0);
}
