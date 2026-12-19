/**
 * Markdown extensions for the docs (build time, used by vite.config.ts):
 *
 * - ```sigma live targets="splunk,esql" focus="5-7"   an editable rule, converted live in
 *   the page (LiveDetection). Flags: `tutorial` (an exercise: no Open in Studio button),
 *   `stacked` (every target's query below the rule, in place of a target picker). Fences straight after it add the events it is
 *   tested against (```json events) and pipelines (```yaml pipeline, or
 *   ```yaml pipeline target="kusto" for one target only) and Sigma filters
 *   (```yaml filter). `focus` (on the rule, a pipeline or a filter fence) lists
 *   the lines to highlight: "3,5-7". `format` picks the backend's output format,
 *   for every target ("savedsearches") or per target ("splunk:savedsearches,esql:siem_rule_ndjson").
 * - Consecutive fences titled with [Name] become one tabbed CodeGroup.
 * - > [!NOTE] / [!TIP] / [!WARNING] / [!DANGER] blockquotes become callouts;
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
import { headingText, parseInfo, slugify } from "./syntax";
import { extractExamples, type ExampleCatalog } from "../lib/docsExamples";

const LANGS = ["yaml", "json", "splunk", "kusto", "sql", "bash", "powershell", "xml", "hcl", "text"] as const;

/** Fence language → Shiki language. Query languages Shiki lacks fall back to close relatives. */
const ALIASES: Record<string, string> = {
  sigma: "yaml",
  yml: "yaml",
  spl: "splunk",
  kql: "kusto",
  esql: "sql",
  sh: "bash",
  ps1: "powershell",
  jsonl: "json",
  logql: "text",
  lucene: "text",
  eql: "text",
  tf: "hcl",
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
};

export function createDocsHighlighter(): Promise<Highlighter> {
  return createHighlighter({ themes: ["github-light", "github-dark-default"], langs: [...LANGS] });
}

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const attr = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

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
        const pipelines: { yaml: string; target?: string; focus?: string }[] = [];
        const filters: { yaml: string; focus?: string }[] = [];
        for (let next = tokens[i + 1]; next?.type === "fence"; next = tokens[i + 1]) {
          const { flags, attrs } = parseInfo(next.info);
          if (flags.has("events")) events = next.content;
          else if (flags.has("pipeline")) pipelines.push({ yaml: next.content, target: attrs.target, focus: attrs.focus });
          else if (flags.has("filter")) filters.push({ yaml: next.content, focus: attrs.focus });
          else break;
          i++;
        }
        const props = [
          `rule="${b64(token.content)}"`,
          events && `events="${b64(events)}"`,
          pipelines.length && `pipelines="${b64(JSON.stringify(pipelines))}"`,
          filters.length && `filters="${b64(JSON.stringify(filters))}"`,
          info.attrs.targets && `targets="${attr(info.attrs.targets)}"`,
          info.attrs.title && `title="${attr(info.attrs.title)}"`,
          info.attrs.focus && `focus="${attr(info.attrs.focus)}"`,
          info.attrs.format && `format="${attr(info.attrs.format)}"`,
          info.flags.has("tutorial") && "tutorial",
          info.flags.has("stacked") && "stacked",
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

  // Callouts: > [!TIP] ...
  md.core.ruler.push("docs_callouts", (state) => {
    const tokens = state.tokens;
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].type !== "blockquote_open") continue;
      const inline = tokens[i + 2];
      const match = inline?.type === "inline" ? /^\[!(NOTE|TIP|WARNING|DANGER|FIELD|TASK)\]\s*/i.exec(inline.content) : null;
      if (!match) continue;
      const kind = match[1].toLowerCase();
      inline.content = inline.content.slice(match[0].length);
      // "> [!TIP] Title" with more lines below: the first line is a title
      const [first, ...rest] = inline.content.split("\n");
      if (first.trim() && rest.join("").trim()) inline.content = `<span class="callout-title">${first.trim()}</span>\n${rest.join("\n")}`;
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
    const lang = info.lang || "text";
    const mapped = ALIASES[lang] ?? lang;
    const shikiLang = (LANGS as readonly string[]).includes(mapped) ? mapped : "text";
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
  const shikiLang = (LANGS as readonly string[]).includes(lang) ? lang : "text";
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

const FRONTMATTER_ID = "virtual:docs-frontmatter";
const EXAMPLES_ID = "virtual:docs-examples";

/** "deeper/dcsync.md" → "deeper/dcsync"; "index.md" → "" (as routed under /docs) */
const docsPath = (file: string) => file.replace(/\.md$/, "").replace(/(^|\/)index$/, "");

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
              const examples = extractExamples(readFileSync(full, "utf8"));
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
            data["./pages/" + relative(pagesDir, full).split(sep).join("/")] = { ...(match ? parseYaml(match[1]) : {}), toc: pageToc(source) };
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
