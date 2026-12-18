#!/usr/bin/env bun
/**
 * Runs the docs prose rules over text that Vale cannot read on its own: strings in Vue
 * components (diagram labels, explorable captions, UI hints), docs/nav.ts, the explorable
 * logic in src/lib/explorables, and the title and description in each page's frontmatter.
 *
 * Each extracted string is written to a markdown shadow file on the same line number it has
 * in the source, so Vale's line numbers point at the real file. Labels (title, label,
 * heading, caption props and keys) become markdown headings, so Docs.SloganHeadings checks
 * them. Only word-level rules apply (.vale/ui.ini): sentence-length rules misfire on labels.
 *
 * Usage: bun scripts/lint-ui-prose.ts [--github]
 * Set VALE to the Vale binary if it is not on PATH. Exits 1 on any error-level alert.
 */
import { Glob } from "bun";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const ROOT = join(import.meta.dir, "..");
const SOURCES = [
    "src/components/**/*.vue",
    "src/views/**/*.vue",
    "src/docs/nav.ts",
    "src/lib/explorables/*.ts",
    "src/docs/pages/**/*.md",
];
const LABEL_KEYS = "title|label|heading|caption|name|legend|summary";
const TEXT_KEYS = `${LABEL_KEYS}|description|note|hint|placeholder|alt|aria-label|text|message|tooltip|detail|body`;

type Line = { text: string; heading: boolean };

/** Tailwind classes, paths, selectors and other code that happens to sit in a string. */
function isCode(s: string): boolean {
    if (/[{}<>`$\\]|=>|\|\||&&|^\s*[./#@]|https?:\/\//.test(s)) return true;
    const tokens = s.trim().split(/\s+/);
    const codeish = tokens.filter((t) => /^[!a-z0-9:/[\]._%#()=&,'-]+$/.test(t) && /[-:[\]/._]/.test(t));
    return codeish.length * 2 >= tokens.length;
}

/** Prose worth checking: two or more words with letters in them. */
function isProse(s: string, minWords: number): boolean {
    const words = s.trim().split(/\s+/).filter((w) => /[A-Za-z]{2}/.test(w));
    return words.length >= minWords && !isCode(s);
}

function blank(text: string, start: number, end: number): string {
    return text.slice(0, start) + text.slice(start, end).replace(/[^\n]/g, " ") + text.slice(end);
}

/** Remove comments without moving any line. */
function stripComments(text: string): string {
    for (const re of [/<!--[\s\S]*?-->/g, /\/\*[\s\S]*?\*\//g, /(^|[^:"'\\])\/\/[^\n]*/g]) {
        text = text.replace(re, (m) => m.replace(/[^\n]/g, " "));
    }
    return text;
}

function add(lines: Map<number, Line[]>, line: number, text: string, heading: boolean) {
    const clean = text.replace(/\s+/g, " ").trim();
    if (!clean) return;
    const list = lines.get(line) ?? [];
    list.push({ text: clean, heading });
    lines.set(line, list);
}

function lineOf(text: string, index: number): number {
    let n = 1;
    for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) n++;
    return n;
}

function extractCode(source: string, lines: Map<number, Line[]>, isVue: boolean) {
    let text = stripComments(source);
    if (isVue) {
        text = text.replace(/<style[\s\S]*?<\/style>/g, (m) => m.replace(/[^\n]/g, " "));
        const tpl = /<template>([\s\S]*)<\/template>/.exec(text);
        if (tpl) {
            const offset = tpl.index + "<template>".length;
            const body = tpl[1];
            // Static attributes that carry text.
            for (const m of body.matchAll(new RegExp(`\\s(${TEXT_KEYS})="([^"]+)"`, "g"))) {
                if (isProse(m[2], 1)) add(lines, lineOf(text, offset + m.index!), m[2], new RegExp(`^(${LABEL_KEYS})$`).test(m[1]));
            }
            // Text nodes, with mustache expressions removed.
            for (const m of body.matchAll(/>([^<>]+)</g)) {
                const raw = m[1].replace(/\{\{[\s\S]*?\}\}/g, " ");
                if (isProse(raw, 2)) add(lines, lineOf(text, offset + m.index! + 1 + m[1].search(/\S/)), raw, false);
            }
            text = blank(text, tpl.index, tpl.index + tpl[0].length);
        }
    }
    // String literals in script code. Skip imports and class bindings.
    text = text.replace(/^\s*import[^\n]*$/gm, (m) => m.replace(/[^\n]/g, " "));
    for (const m of text.matchAll(/(?:(\w[\w-]*)["']?\s*:\s*)?(["'])((?:(?!\2)[^\\\n]|\\.)*)\2/g)) {
        const key = m[1] ?? "";
        if (/^(class|className|icon|accent|path|href|to|id|key|type|lang|target|targets)$/i.test(key)) continue;
        const heading = new RegExp(`^(${LABEL_KEYS})$`).test(key);
        if (isProse(m[3], heading ? 1 : 3)) add(lines, lineOf(text, m.index! + m[0].indexOf(m[2])), m[3].replace(/\\(.)/g, "$1"), heading);
    }
}

function extractFrontmatter(source: string, lines: Map<number, Line[]>) {
    const fm = /^---\n([\s\S]*?)\n---/.exec(source);
    if (!fm) return;
    fm[1].split("\n").forEach((l, i) => {
        const m = /^(title|description):\s*["']?(.*?)["']?\s*$/.exec(l);
        if (m) add(lines, i + 2, m[2], m[1] === "title");
    });
}

const out = mkdtempSync(join(tmpdir(), "ui-prose-"));
if (process.env.DEBUG) console.error(out);
for (const pattern of SOURCES) {
    for (const file of new Glob(pattern).scanSync({ cwd: ROOT })) {
        if (/__tests__|\.test\.ts$/.test(file)) continue;
        const source = readFileSync(join(ROOT, file), "utf8");
        const lines = new Map<number, Line[]>();
        if (file.endsWith(".md")) extractFrontmatter(source, lines);
        else extractCode(source, lines, file.endsWith(".vue"));
        if (!lines.size) continue;
        const total = source.split("\n").length;
        const md: string[] = [];
        for (let n = 1; n <= total; n++) {
            const items = lines.get(n) ?? [];
            const heading = items.find((i) => i.heading);
            md.push(heading ? `# ${items.map((i) => i.text).join(" ")}` : items.map((i) => i.text).join(" "));
        }
        const dest = join(out, `${file}.md`);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, md.join("\n") + "\n");
    }
}

const vale = Bun.spawnSync([process.env.VALE ?? "vale", "--config", join(ROOT, ".vale/ui.ini"), "--output=JSON", "--no-exit", out]);
const stdout = vale.stdout.toString();
if (!stdout.trim().startsWith("{")) {
    console.error(stdout, vale.stderr.toString());
    process.exit(2);
}
const results: Record<string, { Line: number; Span: number[]; Check: string; Message: string; Severity: string }[]> = JSON.parse(stdout);
const github = process.argv.includes("--github");
let errors = 0;
for (const [shadow, alerts] of Object.entries(results)) {
    const file = shadow.slice(out.length + 1).replace(/\.md$/, "");
    for (const a of alerts) {
        if (a.Severity === "error") errors++;
        console.log(
            github
                ? `::${a.Severity === "error" ? "error" : "warning"} file=${file},line=${a.Line},title=${a.Check}::${a.Message}`
                : `${file}:${a.Line} ${a.Severity} ${a.Check}: ${a.Message}`,
        );
    }
}
console.log(`${errors} error(s) in component, nav and frontmatter text.`);
process.exit(errors ? 1 : 0);
