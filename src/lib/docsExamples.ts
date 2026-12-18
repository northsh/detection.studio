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
import { headingText, parseInfo, slugify } from "../docs/syntax";

/** The targets a live block shows when its fence names none (LiveDetection's default) */
export const DEFAULT_TARGETS = ["splunk", "esql", "kusto@microsoft_xdr"];

export interface DocsExample {
  /** The h2 or h3 the example sits under, with its anchor id */
  section?: { id: string; text: string };
  /** The rule's title */
  title: string;
  rule: string;
  /** The ```json events fence, as written (with "_expect" and "_note") */
  events?: string;
  /** Page pipelines: for every target, or for the one they name */
  pipelines: { yaml: string; target?: string }[];
  /** Sigma filter files */
  filters: string[];
  /** Target specs, "kusto@microsoft_xdr" style */
  targets: string[];
}

/** Docs path ("deeper/dcsync") → its examples, in page order */
export type ExampleCatalog = Record<string, DocsExample[]>;

interface Fence {
  info: string;
  content: string;
  /** Only blank lines separate it from the fence before */
  adjacent: boolean;
  section?: { id: string; text: string };
}

/** The page's fences, each with the heading it sits under. */
function fences(markdown: string): Fence[] {
  const body = markdown.replace(/^---\r?\n[\s\S]*?\r?\n---/, "");
  const out: Fence[] = [];
  const seen = new Map<string, number>();
  let section: Fence["section"];
  let open: { marker: string; info: string; lines: string[] } | null = null;
  // Whether anything but blank lines came since the last fence closed
  let gap = true;
  for (const line of body.split("\n")) {
    if (open) {
      const close = /^\s*(`{3,}|~{3,})\s*$/.exec(line);
      if (close && close[1][0] === open.marker[0] && close[1].length >= open.marker.length) {
        out.push({ info: open.info, content: open.lines.join("\n") + "\n", adjacent: !gap, section });
        open = null;
        gap = false;
      } else open.lines.push(line);
      continue;
    }
    const start = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
    if (start) {
      open = { marker: start[1], info: start[2].trim(), lines: [] };
      continue;
    }
    if (line.trim()) gap = true;
    // Heading ids follow markdown-it-anchor: the slug, then "-1", "-2" for repeats
    const h = /^(#{2,3})\s+(.+?)\s*#*\s*$/.exec(line);
    if (h) {
      const text = headingText(h[2]);
      let id = slugify(text);
      const n = seen.get(id);
      seen.set(id, (n ?? 0) + 1);
      if (n) id = `${id}-${n}`;
      section = { id, text };
    }
  }
  return out;
}

/**
 * The page's live examples that open in the Studio. Exercises (`tutorial`)
 * are left out: they are broken on purpose and have no Open in Studio button.
 */
export function extractExamples(markdown: string): DocsExample[] {
  const list = fences(markdown);
  const examples: DocsExample[] = [];
  for (let i = 0; i < list.length; i++) {
    const info = parseInfo(list[i].info);
    if (!info.flags.has("live")) continue;
    const example: DocsExample = {
      section: list[i].section,
      title: info.attrs.title || /^title:\s*(.+)$/m.exec(list[i].content)?.[1]?.trim() || "Detection",
      rule: list[i].content,
      pipelines: [],
      filters: [],
      targets: (info.attrs.targets ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    };
    if (!example.targets.length) example.targets = [...DEFAULT_TARGETS];
    // Fences straight after the rule belong to it, as in src/docs/markdown.ts
    while (list[i + 1]?.adjacent) {
      const next = list[i + 1];
      const { flags, attrs } = parseInfo(next.info);
      if (flags.has("events")) example.events = next.content;
      else if (flags.has("pipeline")) example.pipelines.push(attrs.target ? { yaml: next.content, target: attrs.target } : { yaml: next.content });
      else if (flags.has("filter")) example.filters.push(next.content);
      else break;
      i++;
    }
    if (!info.flags.has("tutorial")) examples.push(example);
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

/** Docs test events as NDJSON for the Studio's data view, without the page's "_expect" and "_note". */
export function eventsToNdjson(json: string | undefined): string | null {
  if (!json?.trim()) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return null;
  }
  const events = (Array.isArray(parsed) ? parsed : [parsed]).filter((e): e is Record<string, unknown> => !!e && typeof e === "object");
  if (!events.length) return null;
  return events
    .map((e) => {
      const { _expect, _note, ...event } = e;
      return JSON.stringify(event);
    })
    .join("\n");
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");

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
  return {
    name: example.title,
    siem,
    pipelines,
    files,
    events: eventsToNdjson(example.events),
    origin: example.section ? `${path}#${example.section.id}` : path,
  };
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
export function pickerPages(
  catalog: ExampleCatalog,
  order: { path: string; title: string; group?: string; attack?: string[] }[],
): PickerPage[] {
  const pages = order
    .filter((p) => catalog[p.path]?.length)
    .map((p) => ({ path: p.path, title: p.title, group: p.group ?? "Docs", attack: p.attack ?? [], examples: catalog[p.path] }));
  const technique = (p: PickerPage) => (p.path.startsWith("deeper/") ? 0 : 1);
  return pages.map((p, i) => [p, i] as const).sort(([a, i], [b, j]) => technique(a) - technique(b) || i - j).map(([p]) => p);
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
