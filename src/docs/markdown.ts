/**
 * Markdown extensions for the docs (build time, used by vite.config.ts):
 *
 * - ```sigma live focus="5-7"   an editable rule, converted live for the platforms its page
 *   applies to (liveTargets.ts), or for those of targets="splunk,esql", in
 *   the page (LiveDetection). Flags: `tutorial` (an exercise: no Open in Studio button),
 *   `stacked` (every target's query below the rule, in place of a target picker),
 *   `exercise` (broken on purpose: a unit test checks some event goes wrong). A block whose section asks the reader to
 *   change something ("Before reading on", a TASK callout) shows when its events are not finished yet. Fences straight after it add the events it is
 *   tested against (```json events) and pipelines (```yaml pipeline, or
 *   ```yaml pipeline target="kusto" for one target only) and Sigma filters
 *   (```yaml filter). `focus` (on the rule, a pipeline or a filter fence) lists
 *   the lines to highlight: "3,5-7". `format` picks the backend's output format,
 *   for every target ("savedsearches") or per target ("splunk:savedsearches,esql:siem_rule_ndjson").
 *   `open="filter"` or `open="pipeline"` opens that file tab first.
 * - Consecutive fences titled with [Name] become one tabbed CodeGroup.
 * - > [!NOTE] / [!TIP] / [!SUCCESS] / [!WARNING] / [!DANGER] blockquotes become callouts;
 *   > [!TIP]- Title folds the callout into a <details> under its title (an exercise's answer),
 *   > [!TIP]+ Title the same, open;
 *   > [!TASK] Title is an exercise for the reader, styled to stand out;
 *   > [!FIELD] Source, year is a field note: a lesson attributed to where it came from;
 *   text on the marker line, with more lines below, is the callout's title.
 * - External links open in a new tab and carry their domain (data-domain),
 *   which the References list at the end of a page shows.
 * - Every other fence is highlighted by Shiki into a CodeBlock.
 */
import type { MarkdownExit as MarkdownIt, Token } from "markdown-exit";
import { createHighlighter, type Highlighter } from "shiki";
import type { Plugin } from "vite";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { parse as parseYaml } from "yaml";
import { headingText, parseInfo, slugify } from "./syntax.ts";
import { renderMermaid } from "./mermaid.ts";
import { ASKS, extractExamples, type ExampleCatalog } from "../lib/docsExamples.ts";
import { defaultTargets, missingPlatforms, pagePath } from "./liveTargets.ts";
import { rawRuleUrl, studioRuleLink } from "../lib/githubRule.ts";
import { parseReference, type Reference } from "../components/docs/references.ts";
import { QUERY_SPECS, textmateGrammar } from "../lib/queryLanguages.ts";

const LANGS = [
  "yaml",
  "json",
  "splunk",
  "kusto",
  "sql",
  "bash",
  "powershell",
  "xml",
  "hcl",
  "ini",
  "python",
  "bat",
  "ruby",
  "csv",
  "text",
  // Query languages Shiki doesn't ship, from src/lib/queryLanguages.ts
  ...Object.keys(QUERY_SPECS),
];

/** Fence language → Shiki language. Query languages Shiki lacks fall back to close relatives. */
const ALIASES: Record<string, string> = {
  sigma: "yaml",
  yml: "yaml",
  spl: "splunk",
  kql: "kusto",
  sh: "bash",
  ps1: "powershell",
  jsonl: "json",
  tf: "hcl",
  txt: "text",
  "yara-l": "yaral",
  cql: "logscale",
  py: "python",
  cmd: "bat",
  batch: "bat",
  conf: "ini",
};

export const LANGUAGE_LABELS: Record<string, string> = {
  sigma: "Sigma",
  yaml: "YAML",
  json: "JSON",
  jsonl: "JSONL",
  spl: "Splunk SPL",
  splunk: "Splunk SPL",
  kql: "Kusto KQL",
  kusto: "Kusto KQL",
  esql: "Elastic ES|QL",
  sql: "SQL",
  logql: "Grafana LogQL",
  lucene: "Lucene",
  eql: "Elastic EQL",
  bash: "Shell",
  powershell: "PowerShell",
  xml: "XML",
  hcl: "HCL",
  tf: "Terraform",
  ini: "INI",
  python: "Python",
  bat: "Batch",
  ruby: "Ruby",
  csv: "CSV",
  text: "Text",
  txt: "Text",
  ...Object.fromEntries(Object.entries(QUERY_SPECS).map(([id, spec]) => [id, spec.label])),
};

export function createDocsHighlighter(): Promise<Highlighter> {
  return createHighlighter({
    themes: ["github-light", "github-dark-default"],
    langs: [...LANGS.filter((l) => !(l in QUERY_SPECS)), ...Object.entries(QUERY_SPECS).map(([id, spec]) => textmateGrammar(id, spec))],
  });
}

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const attr = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
/** lucide "link" */
const HEADING_LINK_ICON =
  '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>';

function html(state: { Token: typeof Token }, content: string): Token {
  const token = new state.Token("html_block", "", 0);
  token.content = content + "\n";
  return token;
}

export function docsMarkdown(md: MarkdownIt, highlighter: Highlighter, base = "/") {
  // Example addresses such as alice@contoso.com are data, not mailto links.
  md.linkify.set({ fuzzyEmail: false });
  // Live examples and code groups: rewrite the token stream before rendering
  md.core.ruler.push("docs_blocks", (state) => {
    const out: Token[] = [];
    const tokens = state.tokens;
    // Each token's part of the page (between two h2 or h3 headings), and whether that part asks the reader to change something
    const partOf: number[] = [];
    const asking: boolean[] = [false];
    for (const t of tokens) {
      if (t.type === "heading_open" && (t.tag === "h2" || t.tag === "h3")) asking.push(false);
      if (t.type === "inline" && ASKS.test(t.content)) asking[asking.length - 1] = true;
      partOf.push(asking.length - 1);
    }
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.type !== "fence") {
        out.push(token);
        continue;
      }
      const info = parseInfo(token.info);

      if (info.flags.has("live")) {
        // Fences straight after it: the events to test against, and pipelines
        // (for every target, or for one with target="kusto")
        let events = "";
        let replay = "";
        const pipelines: { yaml: string; target?: string; focus?: string }[] = [];
        const filters: { yaml: string; focus?: string }[] = [];
        for (let next = tokens[i + 1]; next?.type === "fence"; next = tokens[i + 1]) {
          const { flags, attrs } = parseInfo(next.info);
          if (flags.has("events")) events = next.content;
          else if (flags.has("replay")) replay = next.content;
          else if (flags.has("pipeline")) pipelines.push({ yaml: next.content, target: attrs.target, focus: attrs.focus });
          else if (flags.has("filter")) filters.push({ yaml: next.content, focus: attrs.focus });
          else break;
          i++;
        }
        const path = pagePath(String(state.env?.id ?? ""));
        const block = { rule: token.content, pipelines, filters: filters.map((f) => f.yaml) };
        const targets = info.attrs.targets ?? defaultTargets(path, block).join(",");
        const missing = info.attrs.targets ? "" : missingPlatforms(path, block).join(",");
        const props = [
          `rule="${b64(token.content)}"`,
          events && `events="${b64(events)}"`,
          replay && `replay="${b64(replay)}"`,
          pipelines.length && `pipelines="${b64(JSON.stringify(pipelines))}"`,
          filters.length && `filters="${b64(JSON.stringify(filters))}"`,
          `targets="${attr(targets)}"`,
          missing && `missing="${missing}"`,
          info.attrs.title && `title="${attr(info.attrs.title)}"`,
          info.attrs.focus && `focus="${attr(info.attrs.focus)}"`,
          info.attrs.format && `format="${attr(info.attrs.format)}"`,
          info.attrs.open && `open="${attr(info.attrs.open)}"`,
          info.flags.has("tutorial") && "tutorial",
          info.flags.has("stacked") && "stacked",
          // The events bar says "not finished" only where the page asks the reader to fix something
          (info.flags.has("exercise") || asking[partOf[i]]) && "asks",
        ].filter(Boolean);
        out.push(html(state, `<LiveDetection ${props.join(" ")} />`));
        continue;
      }

      // Consecutive titled fences: one tabbed group
      if (info.title) {
        const group: Token[] = [];
        while (tokens[i]?.type === "fence" && parseInfo(tokens[i].info).title && !parseInfo(tokens[i].info).flags.has("live")) {
          group.push(tokens[i]);
          i++;
        }
        i--;
        if (group.length > 1) {
          out.push(html(state, "<CodeGroup>"), ...group, html(state, "</CodeGroup>"));
          continue;
        }
      }
      out.push(token);
    }
    state.tokens = out;
  });

  // Callouts: > [!TIP] ..., and folded ones: > [!TIP]- Title (closed) or > [!TIP]+ Title (open)
  md.core.ruler.push("docs_callouts", (state) => {
    const tokens = state.tokens;
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].type !== "blockquote_open") continue;
      const inline = tokens[i + 2];
      const match = inline?.type === "inline" ? /^\[!(NOTE|TIP|SUCCESS|WARNING|DANGER|FIELD|TASK)\]([+-]?)[ \t]*/i.exec(inline.content) : null;
      if (!match) continue;
      const kind = match[1].toLowerCase();
      const fold = match[2];
      inline.content = inline.content.slice(match[0].length);
      const [first, ...rest] = inline.content.split("\n");
      if (fold) {
        // A <details> whose summary is the title line; the answer stays hidden until the reader opens it
        const title: Token[] = [];
        state.md.inline.parse(first.trim() || "Show the answer", state.md, state.env, title);
        const close = tokens.findIndex((t, j) => j > i && t.type === "blockquote_close" && t.level === tokens[i].level);
        tokens[close] = html(state, "</details>");
        tokens[i] = html(
          state,
          `<details class="callout callout-${kind} callout-fold" data-callout="${kind}"${fold === "+" ? " open" : ""}>\n<summary><span class="callout-title">${md.renderer.renderInline(title, md.options, state.env)}</span></summary>`,
        );
        if (rest.join("").trim()) {
          inline.content = rest.join("\n");
          inline.children = [];
          state.md.inline.parse(inline.content, state.md, state.env, inline.children);
        } else tokens.splice(i + 1, 3);
        continue;
      }
      // "> [!TIP] Title" with more lines below: the first line is a title
      if (first.trim() && rest.join("").trim()) inline.content = `<span class="callout-title">${first.trim()}</span>\n${rest.join("\n")}`;
      // "> [!TIP] Title" followed by a list or a blank line: the title is a paragraph of its own
      else if (first.trim() && !rest.join("").trim() && tokens[i + 4] && tokens[i + 4].type !== "blockquote_close")
        inline.content = `<span class="callout-title">${first.trim()}</span>`;
      inline.children = [];
      // Re-parse the inline content without the marker
      state.md.inline.parse(inline.content, state.md, state.env, inline.children);
      tokens[i].attrSet("class", `callout callout-${kind}`);
      tokens[i].attrSet("data-callout", kind);
    }
  });

  // "ES|QL" in prose: a taller pipe, which DM Sans draws shorter than the capitals
  md.core.ruler.push("docs_esql", (state) => {
    for (const block of state.tokens) {
      if (block.type !== "inline" || !block.children) continue;
      const children: Token[] = [];
      for (const child of block.children) {
        if (child.type !== "text" || !child.content.includes("ES|QL")) {
          children.push(child);
          continue;
        }
        child.content.split("ES|QL").forEach((part, i) => {
          if (i) {
            const tag = new state.Token("html_inline", "", 0);
            tag.content = 'ES<span class="esql-pipe">|</span>QL';
            children.push(tag);
          }
          if (part) {
            const text = new state.Token("text", "", 0);
            text.content = part;
            children.push(text);
          }
        });
      }
      block.children = children;
    }
  });

  // External links end in an arrow (docs.css). The last word and the arrow sit in
  // one unbreakable span, so the arrow never wraps onto a line by itself.
  md.core.ruler.push("docs_ext_tail", (state) => {
    for (const block of state.tokens) {
      if (block.type !== "inline" || !block.children) continue;
      const kids = block.children;
      for (let i = 0; i < kids.length; i++) {
        if (kids[i].type !== "link_open" || !/^https?:\/\//.test(kids[i].attrGet("href") ?? "")) continue;
        let close = i + 1;
        while (close < kids.length && kids[close].type !== "link_close") close++;
        const last = kids[close - 1];
        if (close >= kids.length || last?.type !== "text") continue;
        const m = /^(.*?)(\S+)$/s.exec(last.content);
        if (!m) continue;
        const open = new state.Token("html_inline", "", 0);
        open.content = '<span class="ext-tail">';
        const word = new state.Token("text", "", 0);
        word.content = m[2];
        const shut = new state.Token("html_inline", "", 0);
        shut.content = "</span>";
        last.content = m[1];
        kids.splice(close, 0, open, word, shut);
        i = close + 3;
      }
    }
  });

  // Links to Sigma rule files on GitHub get an "Open in Studio" icon after them, and
  // data-rule (the raw URL) for the hover peek in RulePeek.vue
  md.core.ruler.push("docs_rule_links", (state) => {
    for (const block of state.tokens) {
      if (block.type !== "inline" || !block.children) continue;
      const kids = block.children;
      for (let i = 0; i < kids.length; i++) {
        const studio = kids[i].type === "link_open" ? studioRuleLink(kids[i].attrGet("href") ?? "", base) : null;
        if (!studio) continue;
        kids[i].attrSet("data-rule", rawRuleUrl(kids[i].attrGet("href")!)!);
        let close = i + 1;
        while (close < kids.length && kids[close].type !== "link_close") close++;
        if (close >= kids.length) continue;
        const icon = new state.Token("html_inline", "", 0);
        icon.content =
          `<a class="rule-studio" href="${studio}" title="Open in Studio" aria-label="Open this rule in the Studio">` +
          '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 2v7.31"/><path d="M14 9.3V1.99"/><path d="M8.5 2h7"/><path d="M14 9.3a6.5 6.5 0 1 1-4 0"/><path d="M5.52 16h12.96"/></svg></a>';
        kids.splice(close + 1, 0, icon);
        i = close + 1;
      }
    }
  });

  // Rule tables (| Rule | Repository | Covers |): the repository becomes a small badge
  // after the rule link, so the table has two columns and fits a desktop column
  md.core.ruler.push("docs_rule_tables", (state) => {
    const tokens = state.tokens;
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].type !== "table_open") continue;
      let end = i + 1;
      while (end < tokens.length && tokens[end].type !== "table_close") end++;
      const headers = tokens
        .slice(i, end)
        .filter((t, k, a) => t.type === "inline" && a[k - 1]?.type === "th_open")
        .map((t) => t.content.trim());
      if (headers.join("|") !== "Rule|Repository|Covers") continue;
      const out: Token[] = [];
      let cell = -1;
      let firstInline: Token | null = null;
      for (let k = i; k <= end; k++) {
        const t = tokens[k];
        if (t.type === "tr_open") {
          cell = -1;
          firstInline = null;
        }
        if (t.type === "th_open" || t.type === "td_open") cell++;
        if (cell === 1 && /^(th|td)_(open|close)$|^inline$/.test(t.type)) {
          if (t.type === "inline" && tokens[k - 1].type === "td_open" && firstInline?.children && t.content.trim()) {
            const badge = new state.Token("html_inline", "", 0);
            badge.content = ` <span class="rule-repo" title="Repository">${attr(t.content.trim())}</span>`;
            firstInline.children.push(badge);
          }
          if (t.type === "th_close" || t.type === "td_close") cell = 1.5;
          continue;
        }
        if (cell === 0 && t.type === "inline") firstInline = t;
        out.push(t);
      }
      tokens.splice(i, end - i + 1, ...out);
      i += out.length - 1;
    }
  });

  // "## References" lists become a References component, with each
  // "[Publisher: Title](url)" item parsed into props at build time
  md.core.ruler.push("docs_references", (state) => {
    const tokens = state.tokens;
    for (let i = 0; i + 3 < tokens.length; i++) {
      const h = tokens[i];
      if (h.type !== "heading_open" || h.tag !== "h2" || tokens[i + 1].content.trim() !== "References") continue;
      const start = i + 3;
      if (tokens[start].type !== "bullet_list_open") continue;
      let end = start + 1;
      let depth = 1;
      for (; end < tokens.length; end++) {
        if (tokens[end].type === "bullet_list_open") depth++;
        if (tokens[end].type === "bullet_list_close" && --depth === 0) break;
      }
      const items: Reference[] = [];
      for (let k = start; k < end; k++) {
        const kids = tokens[k].type === "inline" ? (tokens[k].children ?? []) : [];
        const open = kids.findIndex((c) => c.type === "link_open");
        if (open < 0) continue;
        let text = "";
        for (let c = open + 1; c < kids.length && kids[c].type !== "link_close"; c++) {
          if (kids[c].type === "text" || kids[c].type === "code_inline") text += kids[c].content;
        }
        items.push(parseReference(text, kids[open].attrGet("href") ?? ""));
      }
      if (!items.length) continue;
      tokens.splice(start, end - start + 1, html(state, `<References data="${b64(JSON.stringify(items))}" />`));
    }
  });

  // h2 and h3 end in a link to the section (shown on hover or focus); a click
  // copies the URL (DocsPageEnhancements). Runs after markdown-it-anchor sets the ids.
  md.core.ruler.push("docs_heading_links", (state) => {
    for (let i = 0; i + 1 < state.tokens.length; i++) {
      const h = state.tokens[i];
      const id = h.attrGet("id");
      if (h.type !== "heading_open" || (h.tag !== "h2" && h.tag !== "h3") || !id) continue;
      const link = new state.Token("html_inline", "", 0);
      link.content = `<a class="heading-anchor" href="#${attr(id)}" aria-label="Copy link to this section">${HEADING_LINK_ICON}</a>`;
      state.tokens[i + 1].children?.push(link);
    }
  });

  // Images open in a lightbox (DocsPageEnhancements) by click, Enter or Space
  const defaultImage = md.renderer.rules.image!;
  md.renderer.rules.image = (tokens, idx, options, env, self) => {
    tokens[idx].attrSet("data-zoom", "");
    tokens[idx].attrSet("tabindex", "0");
    tokens[idx].attrSet("role", "button");
    return defaultImage(tokens, idx, options, env, self);
  };

  // Short inline code never breaks inside itself ("certutil -" / "urlcache"); long values may still wrap
  const defaultCode = md.renderer.rules.code_inline!;
  md.renderer.rules.code_inline = (tokens, idx, options, env, self) => {
    if (tokens[idx].content.length <= 30) tokens[idx].attrJoin("class", "nowrap");
    return defaultCode(tokens, idx, options, env, self);
  };

  // Tables scroll sideways inside a wrapper that draws edge shadows while more columns are off-screen
  md.renderer.rules.table_open = () => '<div class="table-wrap"><table>\n';
  md.renderer.rules.table_close = () => "</table></div>\n";

  const defaultLink = md.renderer.rules.link_open ?? ((tokens, idx, options, _env, self) => self.renderToken(tokens, idx, options));
  md.renderer.rules.link_open = (tokens, idx, options, env, self) => {
    const href = tokens[idx].attrGet("href") ?? "";
    if (/^https?:\/\//.test(href)) {
      tokens[idx].attrSet("target", "_blank");
      tokens[idx].attrSet("rel", "noopener");
      tokens[idx].attrSet("class", "ext");
      tokens[idx].attrSet("data-domain", new URL(href).hostname.replace(/^www\./, ""));
    } else if (base !== "/" && href.startsWith("/") && !href.startsWith("//")) {
      // Site-absolute links must stay inside a preview's subpath
      tokens[idx].attrSet("href", base.replace(/\/$/, "") + href);
    }
    return defaultLink(tokens, idx, options, env, self);
  };

  md.renderer.rules.fence = (tokens, idx) => {
    const token = tokens[idx];
    const info = parseInfo(token.info);
    const title = info.title ?? info.attrs.title ?? "";
    if (info.lang === "diff") return renderDiff(highlighter, token.content, title, info.attrs.lang);
    if (info.lang === "mermaid") return renderMermaid(token.content, title);
    const lang = info.lang || "text";
    const mapped = ALIASES[lang] ?? lang;
    const shikiLang = LANGS.includes(mapped) ? mapped : "text";
    const code = highlighter.codeToHtml(token.content.replace(/\n$/, ""), {
      lang: shikiLang,
      themes: { light: "github-light", dark: "github-dark-default" },
      defaultColor: false,
    });
    const label = LANGUAGE_LABELS[lang] ?? lang.toUpperCase();
    // v-pre: query languages use {{ }} and braces Vue must not interpret
    return `<CodeBlock lang="${attr(label)}" title="${attr(title)}">${code.replace("<pre ", "<pre v-pre ")}</CodeBlock>\n`;
  };
}

/**
 * A ```diff fence, highlighted in the language of the file it changes (from
 * lang="yaml" or the title's extension), with the + and - lines marked.
 */
function renderDiff(highlighter: Highlighter, content: string, title: string, langAttr?: string): string {
  const ext = /\.(\w+)$/.exec(title)?.[1] ?? "";
  const lang = langAttr ?? ALIASES[ext] ?? ext;
  const shikiLang = LANGS.includes(lang) ? lang : "text";
  const lines = content.replace(/\n$/, "").split("\n");
  const marks = lines.map((l) => (l[0] === "+" || l[0] === "-" ? l[0] : " "));
  const code = highlighter.codeToHtml(lines.map((l) => l.slice(1)).join("\n"), {
    lang: shikiLang,
    themes: { light: "github-light", dark: "github-dark-default" },
    defaultColor: false,
    transformers: [
      {
        line(node, line) {
          const mark = marks[line - 1];
          if (mark === " ") return;
          this.addClassToHast(node, mark === "+" ? "diff-add" : "diff-remove");
          node.properties["data-diff"] = mark;
        },
      },
    ],
  });
  return `<CodeBlock lang="Diff" title="${attr(title)}">${code.replace("<pre ", "<pre v-pre ")}</CodeBlock>\n`;
}

export { parseInfo, slugify };

/**
 * The page's h2 and h3, read from its markdown at build time so the table of
 * contents is in the prerendered HTML. Ids follow markdown-it-anchor: the
 * slug, and "-1", "-2" for repeats.
 */
export function pageToc(source: string): { id: string; text: string; level: number }[] {
  const body = source.replace(/^---\r?\n[\s\S]*?\r?\n---/, "");
  const toc: { id: string; text: string; level: number }[] = [];
  const seen = new Map<string, number>();
  let fence = "";
  for (const line of body.split("\n")) {
    const f = /^\s*(```+|~~~+)/.exec(line);
    if (f) {
      if (!fence) fence = f[1][0];
      else if (f[1][0] === fence) fence = "";
      continue;
    }
    if (fence) continue;
    const h = /^(#{2,3})\s+(.+?)\s*#*\s*$/.exec(line);
    if (!h) continue;
    const text = headingText(h[2]);
    let id = slugify(text);
    const n = seen.get(id);
    seen.set(id, (n ?? 0) + 1);
    if (n) id = `${id}-${n}`;
    toc.push({ id, text, level: h[1].length });
  }
  return toc;
}

/**
 * Minutes to read a page: prose at 220 words a minute, plus code, tables of
 * events and rules at 60 lines a minute, as readers scan those. At least 1.
 */
export function readingMinutes(source: string): number {
  const body = source.replace(/^---\r?\n[\s\S]*?\r?\n---/, "");
  let words = 0;
  let codeLines = 0;
  let fence = "";
  for (const line of body.split("\n")) {
    const f = /^\s*(```+|~~~+)/.exec(line);
    if (f) {
      if (!fence) fence = f[1][0];
      else if (f[1][0] === fence) fence = "";
      continue;
    }
    if (fence) {
      if (line.trim()) codeLines++;
      continue;
    }
    const text = line.replace(/<[^>]+>/g, " ").replace(/\]\([^)]*\)/g, "]");
    words += text.split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
  }
  return Math.max(1, Math.round(words / 220 + codeLines / 60));
}

const FRONTMATTER_ID = "virtual:docs-frontmatter";
const EXAMPLES_ID = "virtual:docs-examples";

/** "deeper/dcsync.md" → "deeper/dcsync"; "index.md" → "" (as routed under /docs) */
const docsPath = (file: string) => file.replace(/\.md$/, "").replace(/(^|\/)index$/, "");

/**
 * A script line that puts a page's headings on its component, where the "On this page" list reads them
 * (lib/pageHeadings). For unplugin-vue-markdown's `extraScripts`.
 */
export function tocScript(file: string): string {
  return `defineOptions({ docsToc: ${JSON.stringify(pageToc(readFileSync(file, "utf8"))).replace(/</g, "\\u003c")} });`;
}

/**
 * `virtual:docs-frontmatter`: every page's frontmatter keyed by its glob path
 * ("./pages/splunk/index.md"), so the nav doesn't import the pages to read titles.
 *
 * `virtual:docs-examples`: every page's live examples keyed by docs path
 * ("deeper/dcsync"), for the Studio's technique picker and ?example= links
 * (lib/docsExamples). The Studio imports it lazily, so it is its own chunk.
 */
export function docsFrontmatterPlugin(pagesDir: string): Plugin {
  const resolved = "\0" + FRONTMATTER_ID;
  const resolvedExamples = "\0" + EXAMPLES_ID;
  return {
    name: "docs-frontmatter",
    resolveId: (id) => (id === FRONTMATTER_ID ? resolved : id === EXAMPLES_ID ? resolvedExamples : undefined),
    load(id) {
      if (id === resolvedExamples) {
        const catalog: ExampleCatalog = {};
        const walk = (dir: string) => {
          for (const entry of readdirSync(dir, { withFileTypes: true })) {
            const full = join(dir, entry.name);
            if (entry.isDirectory()) walk(full);
            else if (entry.name.endsWith(".md")) {
              this.addWatchFile(full);
              const examples = extractExamples(readFileSync(full, "utf8"), (block) => defaultTargets(pagePath(full), block));
              if (examples.length) catalog[docsPath(relative(pagesDir, full).split(sep).join("/"))] = examples;
            }
          }
        };
        walk(pagesDir);
        return `export default ${JSON.stringify(catalog)};`;
      }
      if (id !== resolved) return;
      const data: Record<string, unknown> = {};
      const walk = (dir: string) => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          const full = join(dir, entry.name);
          if (entry.isDirectory()) walk(full);
          else if (entry.name.endsWith(".md")) {
            this.addWatchFile(full);
            const source = readFileSync(full, "utf8");
            const match = source.match(/^---\r?\n([\s\S]*?)\r?\n---/);
            data["./pages/" + relative(pagesDir, full).split(sep).join("/")] = {
              ...(match ? parseYaml(match[1]) : {}),
              minutes: readingMinutes(source),
            };
          }
        }
      };
      walk(pagesDir);
      return `export default ${JSON.stringify(data)};`;
    },
    handleHotUpdate({ file, server }) {
      if (!file.startsWith(pagesDir) || !file.endsWith(".md")) return;
      for (const id of [resolved, resolvedExamples]) {
        const mod = server.moduleGraph.getModuleById(id);
        if (mod) server.moduleGraph.invalidateModule(mod);
      }
    },
  };
}
