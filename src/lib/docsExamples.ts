/**
 * Docs examples as Studio workspaces. Every ```sigma live fence in the docs,
 * with the events, pipelines and filters fenced straight after it, can open
 * as a workspace: from a docs page's "Open in Studio" button, from the
 * Studio's technique picker, or from a link such as
 * /?example=deeper/dcsync&section=allow-named-accounts.
 *
 * Pure and free of path aliases: the build (src/docs/markdown.ts, through
 * vite.config.ts) imports it to read the pages, and the browser to load them.
 */
import { headingText, parseInfo, slugify } from "../docs/syntax.ts";
import { parseReplay } from "./docsReplay.ts";
import type { RunLog } from "./runLog.ts";

/** The targets of a block whose fence names none, where the page's own (src/docs/liveTargets.ts) aren't at hand */
export const DEFAULT_TARGETS = ["splunk", "esql", "kusto@microsoft_xdr"];

export interface DocsExample {
  /** The h2 or h3 the example sits under, with its anchor id */
  section?: { id: string; text: string };
  /** The rule's title */
  title: string;
  rule: string;
  /** The ```json events fence, as written (with "_expect" and "_note") */
  events?: string;
  /** The ```json replay fence of a correlation rule: runs of events, each with whether it should alert (docsReplay.ts) */
  replay?: string;
  /** Page pipelines: for every target, or for the one they name */
  pipelines: { yaml: string; target?: string }[];
  /** Sigma filter files */
  filters: string[];
  /** Target specs, "kusto@microsoft_xdr" style */
  targets: string[];
  /** The fence's `format` attribute: "savedsearches", or "splunk:savedsearches,esql:siem_rule_ndjson" */
  format?: string;
}

/** Docs path ("deeper/dcsync") → its examples, in page order */
export type ExampleCatalog = Record<string, DocsExample[]>;

interface Fence {
  info: string;
  content: string;
  /** Only blank lines separate it from the fence before */
  adjacent: boolean;
  section?: { id: string; text: string };
  /** Its section's prose asks the reader to do something (ASKS) */
  asks: boolean;
}

/** Prose that asks the reader to change something: an exercise prompt or a task callout */
export const ASKS = /Before reading on|\[!TASK\]/i;

/** The page's fences, each with the heading it sits under. */
function fences(markdown: string): Fence[] {
  const body = markdown.replace(/^---\r?\n[\s\S]*?\r?\n---/, "");
  const out: (Fence & { part: number })[] = [];
  // Whether each part of the page (the text between two h2 or h3 headings) asks the reader
  const asking: boolean[] = [false];
  const seen = new Map<string, number>();
  let section: Fence["section"];
  let open: { marker: string; info: string; lines: string[]; quoted: boolean } | null = null;
  // Whether anything but blank lines came since the last fence closed
  let gap = true;
  for (const raw of body.split("\n")) {
    // Fences inside a callout (a folded answer: "> ```sigma live") read like any other
    const quoted = raw.startsWith(">");
    const line = open && !open.quoted ? raw : raw.replace(/^>[ ]?/, "");
    if (open) {
      const close = /^\s*(`{3,}|~{3,})\s*$/.exec(line);
      if (close && close[1][0] === open.marker[0] && close[1].length >= open.marker.length) {
        out.push({ info: open.info, content: open.lines.join("\n") + "\n", adjacent: !gap, section, asks: false, part: asking.length - 1 });
        open = null;
        gap = false;
      } else open.lines.push(line);
      continue;
    }
    const start = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
    if (start) {
      open = { marker: start[1], info: start[2].trim(), lines: [], quoted };
      continue;
    }
    if (line.trim()) gap = true;
    if (ASKS.test(line)) asking[asking.length - 1] = true;
    // Heading ids follow markdown-it-anchor: the slug, then "-1", "-2" for repeats
    const h = /^(#{2,3})\s+(.+?)\s*#*\s*$/.exec(line);
    if (h) {
      const text = headingText(h[2]);
      let id = slugify(text);
      const n = seen.get(id);
      seen.set(id, (n ?? 0) + 1);
      if (n) id = `${id}-${n}`;
      section = { id, text };
      asking.push(false);
    }
  }
  return out.map(({ part, ...fence }) => ({ ...fence, asks: asking[part] }));
}

/**
 * The page's live examples that open in the Studio. Exercises (`tutorial`)
 * are left out: they are broken on purpose and have no Open in Studio button.
 * `defaults` gives the targets of a block whose fence names none.
 */
export function extractExamples(markdown: string, defaults?: (block: LiveBlock) => string[]): DocsExample[] {
  return extractLiveBlocks(markdown, defaults).filter((e) => !e.tutorial);
}

/** A live block as written, with its fence flags. */
export type LiveBlock = DocsExample & {
  /** A walkthrough block with no Open in Studio button */
  tutorial: boolean;
  /** Broken on purpose: some of its events must behave wrongly until the reader fixes the rule */
  exercise: boolean;
  /** The block's section asks the reader to change something, so its events bar says when it is not finished */
  asks: boolean;
  /** The fence names no targets, so it shows the platforms its page applies to */
  defaulted: boolean;
  /** Named targets that refuse the rule on purpose, as the text around the block explains (docs-targets.ts --check) */
  fails: string[];
};

/** Every live block on the page, tutorials included. */
export function extractLiveBlocks(markdown: string, defaults?: (block: LiveBlock) => string[]): LiveBlock[] {
  const list = fences(markdown);
  const examples: LiveBlock[] = [];
  for (let i = 0; i < list.length; i++) {
    const info = parseInfo(list[i].info);
    if (!info.flags.has("live")) continue;
    const example: LiveBlock = {
      tutorial: info.flags.has("tutorial"),
      exercise: info.flags.has("exercise"),
      asks: list[i].asks,
      defaulted: !info.attrs.targets,
      fails: (info.attrs.fails ?? "").split(",").filter(Boolean),
      section: list[i].section,
      title: info.attrs.title || /^title:\s*(.+)$/m.exec(list[i].content)?.[1]?.trim() || "Detection",
      rule: list[i].content,
      pipelines: [],
      filters: [],
      targets: (info.attrs.targets ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    };
    if (info.attrs.format) example.format = info.attrs.format;
    // Fences straight after the rule belong to it, as in src/docs/markdown.ts
    while (list[i + 1]?.adjacent) {
      const next = list[i + 1];
      const { flags, attrs } = parseInfo(next.info);
      if (flags.has("events")) example.events = next.content;
      else if (flags.has("replay")) example.replay = next.content;
      else if (flags.has("pipeline")) example.pipelines.push(attrs.target ? { yaml: next.content, target: attrs.target } : { yaml: next.content });
      else if (flags.has("filter")) example.filters.push(next.content);
      else break;
      i++;
    }
    if (!example.targets.length) example.targets = defaults?.(example) ?? [...DEFAULT_TARGETS];
    examples.push(example);
  }
  return examples;
}

/** The example a link names: the first under the section, else the page's first. */
export function pickExample(examples: DocsExample[], section?: string | null): DocsExample | undefined {
  return (section && examples.find((e) => e.section?.id === section)) || examples[0];
}

/** A Studio link that opens a docs example: /?example=deeper/dcsync&section=allow-named-accounts */
export function exampleLink(path: string, section?: string): string {
  const params = new URLSearchParams({ example: path });
  if (section) params.set("section", section);
  return `/?${params.toString().replace(/%2F/g, "/")}`;
}

/**
 * The output format a live fence's `format` attribute picks for a target.
 * Entries are comma-separated: "target:format" for one target, or a bare
 * format for every target in the block ("savedsearches").
 */
export function formatFor(attr: string | undefined, target: string): string | undefined {
  let any: string | undefined;
  for (const entry of (attr ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)) {
    const at = entry.indexOf(":");
    if (at < 0) any ??= entry;
    else if (entry.slice(0, at).trim() === target) return entry.slice(at + 1).trim() || undefined;
  }
  return any;
}

/** What the page says should happen to one test event, from "_expect" and "_note" */
export interface Expectation {
  expect?: boolean;
  note?: string;
}

/**
 * Docs test events as NDJSON for the Studio's data view, with the page's
 * "_expect" and "_note" taken out and kept alongside, one per NDJSON line.
 */
export function splitEvents(json: string | undefined): { ndjson: string; expectations: Expectation[] } | null {
  if (!json?.trim()) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return null;
  }
  const events = (Array.isArray(parsed) ? parsed : [parsed]).filter((e): e is Record<string, unknown> => !!e && typeof e === "object");
  if (!events.length) return null;
  const expectations: Expectation[] = [];
  const lines = events.map((e) => {
    const { _expect, _note, ...event } = e;
    const expectation: Expectation = {};
    if (_expect !== undefined) expectation.expect = _expect === true || _expect === "match";
    if (typeof _note === "string") expectation.note = _note;
    expectations.push(expectation);
    return JSON.stringify(event);
  });
  return { ndjson: lines.join("\n"), expectations };
}

/**
 * A correlation's replayed runs as one stream of data. An event in a run that
 * should stay quiet must not raise an alert. Where the alert falls in the
 * other runs depends on the threshold, so their events carry the note alone.
 */
export function replayData(json: string | undefined): { ndjson: string; expectations: Expectation[] } | null {
  const runs = parseReplay(json);
  if (!runs.length) return null;
  return {
    ndjson: runs.flatMap((r) => r.events.map((e) => JSON.stringify(e))).join("\n"),
    expectations: runs.flatMap((r) => r.events.map(() => (r.alert ? { note: r.note } : { note: r.note, expect: false }))),
  };
}

/** Docs test events as NDJSON for the Studio's data view, without the page's "_expect" and "_note". */
export function eventsToNdjson(json: string | undefined): string | null {
  return splitEvents(json)?.ndjson ?? null;
}

/** One event the rule handled differently from what the page expects */
export interface WrongEvent {
  /** The event's index in the data (its NDJSON line, from 0) */
  index: number;
  note?: string;
  /** "missed": should match and does not. "false-positive": should be ignored and matches. */
  verdict: "missed" | "false-positive";
}

/** How the rule's matches compare with the page's expectations: "N/M as expected" */
export function gradeExpectations(expectations: Expectation[], matched: Iterable<number>): { passing: number; graded: number; wrong: WrongEvent[] } {
  const hits = new Set(matched);
  let passing = 0;
  let graded = 0;
  const wrong: WrongEvent[] = [];
  expectations.forEach((e, index) => {
    if (e.expect === undefined) return;
    graded++;
    const hit = hits.has(index);
    if (hit === e.expect) passing++;
    else wrong.push({ index, note: e.note, verdict: e.expect ? "missed" : "false-positive" });
  });
  return { passing, graded, wrong };
}

const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_|_$/g, "");

/** What a new workspace holds for an example, before ids are assigned. */
export interface ExampleSeed {
  name: string;
  /** The Studio target id, e.g. "kusto" */
  siem: string;
  /** Built-in pipelines selected for it */
  pipelines: string[];
  files: { name: string; content: string; type: "sigma" | "pipeline" | "filter" }[];
  /** NDJSON for the data view, or null */
  events: string | null;
  /** The Labs log that the events are from. The workspace keeps this instead of the events */
  log?: RunLog;
  /** What the page expects of each event, aligned with the NDJSON lines */
  expectations?: Expectation[];
  /** The output format for the target, when the fence picks one */
  format?: string;
  /** The docs page and section it came from, e.g. "deeper/dcsync#allow-named-accounts" */
  origin: string;
}

/**
 * The workspace for an example on a target (its first one by default): the
 * rule, the page pipelines that apply to that target, its filters and its
 * events, with the target's built-in pipelines selected.
 */
export function exampleSeed(example: DocsExample, path: string, spec = example.targets[0] ?? DEFAULT_TARGETS[0]): ExampleSeed {
  const [siem, ...rest] = spec.split("@");
  const pipelines = rest.flatMap((p) => p.split("+")).filter(Boolean);
  const files: ExampleSeed["files"] = [{ name: slug(example.title) || "rule", content: example.rule, type: "sigma" }];
  example.pipelines
    .filter((p) => !p.target || p.target === spec || p.target === siem)
    .forEach((p, i) => files.push({ name: i ? `docs_pipeline_${i + 1}` : "docs_pipeline", content: p.yaml, type: "pipeline" }));
  example.filters.forEach((content, i) => files.push({ name: i ? `docs_filter_${i + 1}` : "docs_filter", content, type: "filter" }));
  const events = replayData(example.replay) ?? splitEvents(example.events);
  const seed: ExampleSeed = {
    name: example.title,
    siem,
    pipelines,
    files,
    events: events?.ndjson ?? null,
    origin: example.section ? `${path}#${example.section.id}` : path,
  };
  if (events?.expectations.some((e) => e.expect !== undefined)) seed.expectations = events.expectations;
  const format = formatFor(example.format, siem);
  if (format) seed.format = format;
  return seed;
}

/** The parts of a workspace an example fills in, to tell whether it has changed since */
export interface SeedState {
  siem: string;
  pipelines: string[];
  files: { name: string; content: string; type: string }[];
  events: string | null;
  log?: RunLog;
  format?: string;
}

/**
 * A short hash of a workspace's example content. The workspace keeps the hash
 * it was created with, so opening the same example again can reuse it while
 * nothing in it has changed.
 */
export function seedFingerprint(state: SeedState): string {
  const text = JSON.stringify([
    state.siem,
    state.pipelines,
    state.files.map((f) => [f.name, f.content, f.type]),
    state.log ? JSON.stringify(state.log) : (state.events ?? ""),
    state.format ?? "",
  ]);
  // FNV-1a, 32-bit, plus the length: enough to notice an edit
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return `${(h >>> 0).toString(36)}-${text.length.toString(36)}`;
}

/** A docs page in the Studio's picker, with the examples it can open */
export interface PickerPage {
  path: string;
  title: string;
  /** The nav group, e.g. "Credential access" */
  group: string;
  /** ATT&CK technique IDs from the page's frontmatter */
  attack: string[];
  examples: DocsExample[];
}

/**
 * The picker's pages in nav order: technique pages ("deeper/") first, as
 * they are what most people start from, then the rest of the docs.
 */
export function pickerPages(catalog: ExampleCatalog, order: { path: string; title: string; group?: string; attack?: string[] }[]): PickerPage[] {
  const pages = order
    .filter((p) => catalog[p.path]?.length)
    .map((p) => ({ path: p.path, title: p.title, group: p.group ?? "Docs", attack: p.attack ?? [], examples: catalog[p.path] }));
  const technique = (p: PickerPage) => (p.path.startsWith("deeper/") ? 0 : 1);
  return pages
    .map((p, i) => [p, i] as const)
    .sort(([a, i], [b, j]) => technique(a) - technique(b) || i - j)
    .map(([p]) => p);
}

/**
 * Pages and examples matching every word of a query, against the page
 * title, path, group, ATT&CK IDs, and each example's title, section and rule.
 * A page whose own text matches keeps all its examples.
 */
export function filterPickerPages(pages: PickerPage[], query: string): PickerPage[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return pages;
  const matches = (text: string) => words.every((w) => text.includes(w));
  return pages.flatMap((page) => {
    const pageText = [page.title, page.path, page.group, ...page.attack].join(" ").toLowerCase();
    if (matches(pageText)) return [page];
    const examples = page.examples.filter((e) => matches(`${pageText} ${e.title} ${e.section?.text ?? ""} ${e.rule}`.toLowerCase()));
    return examples.length ? [{ ...page, examples }] : [];
  });
}
