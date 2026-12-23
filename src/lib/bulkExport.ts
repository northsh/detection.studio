/**
 * Assemble the queries of a bulk conversion into a single file or a zip.
 */
import JSZip from "jszip";
import * as yaml from "js-yaml";

export interface BulkResult {
  /** File name the rule came from, without extension. */
  name: string;
  /** The rule's title, when it has one. */
  title?: string;
  query?: string;
  error?: string;
}

export interface QueryKind {
  extension: string;
  /** How a one-line comment is written, or null when the format has none (JSON). */
  comment: ((text: string) => string) | null;
  /** "json" outputs are merged into an array; "ndjson" into lines. */
  merge: "text" | "json" | "ndjson";
}

const SQL = new Set(["sqlite", "athena", "clickhouse", "databricks", "openobserve", "surreal_ql"]);
const SLASH = new Set(["kusto", "esql", "eql", "log_scale", "sentinel_one_pq", "panther", "tenzir"]);

/** Pick an extension and comment style from the target, format and an actual output. */
export function queryKind(siem: string, format: string, sample = ""): QueryKind {
  const text = sample.trimStart();
  if (format.endsWith("ndjson")) return { extension: "ndjson", comment: null, merge: "ndjson" };
  if (format === "terraform") return { extension: "tf", comment: (t) => `# ${t}`, merge: "text" };
  // Google's Content Manager reads one .yaral file per rule
  if (format === "yara_l") return { extension: "yaral", comment: (t) => `// ${t}`, merge: "text" };
  if (format === "savedsearches") return { extension: "conf", comment: (t) => `# ${t}`, merge: "text" };
  // JSON only if it parses: LogQL starts with `{`, an INI stanza with `[`
  if (/^[[{]/.test(text) && isJson(text)) return { extension: "json", comment: null, merge: "json" };
  if (format !== "default" && /^(---|[\w-]+:\s)/.test(text)) {
    return { extension: "yml", comment: (t) => `# ${t}`, merge: "text" };
  }
  if (SQL.has(siem)) return { extension: "sql", comment: (t) => `-- ${t}`, merge: "text" };
  if (siem === "kusto") return { extension: "kql", comment: (t) => `// ${t}`, merge: "text" };
  if (siem === "splunk") return { extension: "spl", comment: (t) => "```" + t.replace(/`/g, "'") + "```", merge: "text" };
  if (SLASH.has(siem)) return { extension: "txt", comment: (t) => `// ${t}`, merge: "text" };
  return { extension: "txt", comment: (t) => `# ${t}`, merge: "text" };
}

function isJson(text: string): boolean {
  try {
    parseJson(text);
    return true;
  } catch {
    return false;
  }
}

function parseJson(text: string): unknown[] {
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) ? value : [value];
  } catch {
    // Several JSON documents, one per line
    return text
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => JSON.parse(l));
  }
}

/** All successful queries in one file. Failures are listed in comments where the format allows. */
export function combinedFile(results: BulkResult[], kind: QueryKind): string {
  const ok = results.filter((r) => r.query !== undefined && r.error === undefined);
  if (kind.merge === "json") {
    return (
      JSON.stringify(
        ok.flatMap((r) => parseJson(r.query!)),
        null,
        2,
      ) + "\n"
    );
  }
  if (kind.merge === "ndjson") {
    return ok.flatMap((r) => parseJson(r.query!).map((v) => JSON.stringify(v))).join("\n") + "\n";
  }
  // One line each, or the rest of a multi-line title would land in the query
  const comment = (text: string) => kind.comment!(text.replace(/\s*[\r\n]+\s*/g, " "));
  const parts = ok.map((r) => `${comment(r.title ?? r.name)}\n${r.query!.trim()}`);
  const failed = results.filter((r) => r.error !== undefined);
  if (failed.length) {
    parts.push(
      [
        comment(`${failed.length} rule${failed.length === 1 ? "" : "s"} could not be converted:`),
        ...failed.map((r) => comment(`  ${r.name}: ${firstLine(r.error!)}`)),
      ].join("\n"),
    );
  }
  return parts.join("\n\n") + "\n";
}

/** The last meaningful line of a (Python) error. */
export function firstLine(error: string): string {
  const lines = error
    .trim()
    .split("\n")
    .filter((l) => l.trim());
  return (lines[lines.length - 1] ?? error).replace(/^[\w.]+Error:\s*/, "").slice(0, 300);
}

/** Names Windows reserves for devices, whatever the extension. */
const RESERVED = /^(con|prn|aux|nul|com\d|lpt\d)$/i;

/** A file name safe on every OS: letters of any script, digits, `_ . -`; not hidden, not a device name. */
export function safeName(name: string): string {
  const safe = name.replace(/[^\p{L}\p{N}\p{M}_.-]+/gu, "_").replace(/^[_.]+|[_.]+$/g, "") || "rule";
  // Windows reserves the device name before any extension: "nul.txt" too
  return safe.replace(/^[^.]+/, (stem) => (RESERVED.test(stem) ? `${stem}_` : stem));
}

/** One file per rule, plus a summary of what failed. */
export async function zipQueries(results: BulkResult[], kind: QueryKind, meta: { siemName: string; format: string }): Promise<Blob> {
  const zip = new JSZip();
  // Lower case: "Rule" and "rule" are one file on Windows and macOS
  const used = new Set<string>();
  for (const r of results) {
    if (r.query === undefined || r.error !== undefined) continue;
    const base = safeName(r.name);
    let name = base;
    for (let n = 1; used.has(name.toLowerCase()); n++) name = `${base}_${n}`;
    used.add(name.toLowerCase());
    zip.file(`${name}.${kind.extension}`, r.query.trimEnd() + "\n");
  }
  const failed = results.filter((r) => r.error !== undefined);
  const lines = [
    `# Converted with Detection Studio`,
    ``,
    `- Target: ${meta.siemName}`,
    `- Format: ${meta.format}`,
    `- Rules converted: ${results.length - failed.length} of ${results.length}`,
  ];
  if (failed.length) {
    lines.push(``, `## Not converted`, ``, ...failed.map((r) => `- \`${r.name}\`: ${firstLine(r.error!)}`));
  }
  zip.file("README.md", lines.join("\n") + "\n");
  return zip.generateAsync({ type: "blob" });
}

/** Rule title from YAML, parsing only the `title:` key (and its continuation lines). */
export function ruleTitle(content: string): string | undefined {
  const lines = content.split("\n");
  const start = lines.findIndex((l) => /^title:(\s|$)/.test(l));
  if (start < 0) return undefined;
  let end = start + 1;
  while (end < lines.length && (/^[ \t]/.test(lines[end]) || !lines[end].trim())) end++;
  let title: unknown;
  try {
    title = (yaml.load(lines.slice(start, end).join("\n")) as { title?: unknown }).title;
  } catch {
    title = lines[start]
      .slice("title:".length)
      .trim()
      .replace(/^["']|["']$/g, "");
  }
  if (typeof title !== "string" && typeof title !== "number") return undefined;
  return String(title).replace(/\s+/g, " ").trim() || undefined;
}

/** Save a blob or text as a file. */
export function download(content: Blob | string, fileName: string, type = "text/plain"): void {
  const blob = typeof content === "string" ? new Blob([content], { type }) : content;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = fileName;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
