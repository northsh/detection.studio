/**
 * Markdown extensions for the docs (build time, used by vite.config.ts):
 *
 * - ```sigma live targets="splunk,esql"   an editable rule, converted live in
 *   the page (LiveDetection). A ```json events fence straight after it gives
 *   the events the rule is tested against.
 * - Consecutive fences titled with [Name] become one tabbed CodeGroup.
 * - > [!NOTE] / [!TIP] / [!WARNING] / [!DANGER] blockquotes become callouts.
 * - Every other fence is highlighted by Shiki into a CodeBlock.
 */
import type { MarkdownExit as MarkdownIt, Token } from "markdown-exit";
import { createHighlighter, type Highlighter } from "shiki";

const LANGS = ["yaml", "json", "splunk", "kusto", "sql", "bash", "powershell", "xml", "text"] as const;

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
};

export const LANGUAGE_LABELS: Record<string, string> = {
  sigma: "Sigma",
  yaml: "YAML",
  json: "JSON",
  jsonl: "JSONL",
  spl: "SPL",
  splunk: "SPL",
  kql: "KQL",
  kusto: "KQL",
  esql: "ES|QL",
  sql: "SQL",
  logql: "LogQL",
  lucene: "Lucene",
  eql: "EQL",
  bash: "Shell",
  powershell: "PowerShell",
  xml: "XML",
};

export function createDocsHighlighter(): Promise<Highlighter> {
  return createHighlighter({ themes: ["github-light", "github-dark-default"], langs: [...LANGS] });
}

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const attr = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/** `sigma live targets="a,b" title="x"` → { lang, flags, attrs, title } */
export function parseInfo(info: string): { lang: string; flags: Set<string>; attrs: Record<string, string>; title?: string } {
  const attrs: Record<string, string> = {};
  let rest = info.replace(/(\w+)="([^"]*)"/g, (_m, k: string, v: string) => {
    attrs[k] = v;
    return "";
  });
  let title: string | undefined;
  rest = rest.replace(/\[([^\]]+)\]/, (_m, t: string) => {
    title = t;
    return "";
  });
  const [lang = "", ...flags] = rest.trim().split(/\s+/);
  return { lang, flags: new Set(flags.filter(Boolean)), attrs, title };
}

function html(state: { Token: typeof Token }, content: string): Token {
  const token = new state.Token("html_block", "", 0);
  token.content = content + "\n";
  return token;
}

export function docsMarkdown(md: MarkdownIt, highlighter: Highlighter) {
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
        const next = tokens[i + 1];
        let events = "";
        if (next?.type === "fence" && parseInfo(next.info).flags.has("events")) {
          events = next.content;
          i++;
        }
        const props = [
          `rule="${b64(token.content)}"`,
          events && `events="${b64(events)}"`,
          info.attrs.targets && `targets="${attr(info.attrs.targets)}"`,
          info.attrs.title && `title="${attr(info.attrs.title)}"`,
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
      const match = inline?.type === "inline" ? /^\[!(NOTE|TIP|WARNING|DANGER)\]\s*/i.exec(inline.content) : null;
      if (!match) continue;
      const kind = match[1].toLowerCase();
      inline.content = inline.content.slice(match[0].length);
      inline.children = [];
      // Re-parse the inline content without the marker
      state.md.inline.parse(inline.content, state.md, state.env, inline.children);
      tokens[i].attrSet("class", `callout callout-${kind}`);
      tokens[i].attrSet("data-callout", kind);
    }
  });

  md.renderer.rules.fence = (tokens, idx) => {
    const token = tokens[idx];
    const info = parseInfo(token.info);
    const lang = info.lang || "text";
    const mapped = ALIASES[lang] ?? lang;
    const shikiLang = (LANGS as readonly string[]).includes(mapped) ? mapped : "text";
    const code = highlighter.codeToHtml(token.content.replace(/\n$/, ""), {
      lang: shikiLang,
      themes: { light: "github-light", dark: "github-dark-default" },
      defaultColor: false,
    });
    const label = LANGUAGE_LABELS[lang] ?? lang.toUpperCase();
    const title = info.title ?? info.attrs.title ?? "";
    // v-pre: query languages use {{ }} and braces Vue must not interpret
    return `<CodeBlock lang="${attr(label)}" title="${attr(title)}">${code.replace("<pre ", "<pre v-pre ")}</CodeBlock>\n`;
  };
}
