/**
 * Plain markdown copies of the docs pages, for readers and for language models:
 * /docs/<path>.md for each page, /llms.txt (an index) and /llms-full.txt (every
 * page). Pure functions; the Vite plugin in lib/plugins/docsMarkdownPlugin.ts
 * reads the files, and PageActions uses `pageMarkdown` for "Copy page".
 */

export const SITE_ORIGIN = "https://detection.studio";
export const SITE_TITLE = "detection.studio";
export const SITE_SUMMARY =
  "Docs for detection engineers: Sigma rules converted live to Splunk SPL, Elastic ES|QL, Kusto and other query languages, with the quirks of each.";

export interface ExportPage {
  /** Docs path as routed under /docs ("" is /docs itself) */
  path: string;
  title: string;
  description?: string;
  /** Markdown body, frontmatter removed */
  body: string;
}

export interface ExportNavGroup {
  title: string;
  pages: string[];
}

/** Removes a leading `---` YAML frontmatter block. */
export function stripFrontmatter(source: string): string {
  return source.replace(/^---\r?\n[\s\S]*?\r?\n---[ \t]*(\r?\n|$)/, "").replace(/^\s+/, "");
}

/** "deeper/dcsync.md" → "deeper/dcsync"; "index.md" → "" */
export function docsPathOf(file: string): string {
  return file.replace(/\.md$/, "").replace(/(^|\/)index$/, "");
}

/** The page's URL path: "/docs" or "/docs/<path>" */
export const pageUrl = (path: string) => (path ? `/docs/${path}` : "/docs");

/** Where the page's markdown copy is served: "/docs.md" or "/docs/<path>.md" */
export const markdownUrl = (path: string) => `${pageUrl(path)}.md`;

/**
 * Site-absolute links and images ("](/docs/x)", `src="/images/..."`) become
 * absolute URLs, so the copy works outside the site. Code fences are left alone.
 */
export function absolutiseLinks(body: string, origin = SITE_ORIGIN): string {
  let fence = "";
  return body
    .split("\n")
    .map((line) => {
      const f = /^\s*(```+|~~~+)/.exec(line);
      if (f) {
        if (!fence) fence = f[1][0];
        else if (f[1][0] === fence) fence = "";
        return line;
      }
      if (fence) return line;
      return line.replace(/\]\(\/(?!\/)/g, `](${origin}/`).replace(/\b(src|href)="\/(?!\/)/g, `$1="${origin}/`);
    })
    .join("\n");
}

/** Link cards as a plain list of links, titled like the page they open. `titles` maps a page path to its title. */
export function expandCards(markdown: string, titles: Map<string, string>): string {
  return markdown.replace(/^<Cards>\n([\s\S]*?)^<\/Cards>$/gm, (_, cards: string) =>
    [...cards.matchAll(/<Card\b([^>]*)>([\s\S]*?)<\/Card>/g)]
      .map(([, attrs, text]) => {
        const attr = (name: string) => new RegExp(`\\b${name}="([^"]*)"`).exec(attrs)?.[1];
        const href = attr("href") ?? "";
        const path = href.split("#")[0].replace(/^\/docs\/?/, "");
        return `- [${attr("title") ?? titles.get(path) ?? href}](${href}): ${text.trim()}`;
      })
      .join("\n"),
  );
}

/** One page as standalone markdown: a title line, the description, then the body. */
export function pageMarkdown(page: ExportPage, origin = SITE_ORIGIN): string {
  const head = [`# ${page.title}`, ""];
  if (page.description) head.push(`> ${page.description}`, "");
  head.push(`Source: ${origin}${pageUrl(page.path)}`, "");
  return head.join("\n") + "\n" + absolutiseLinks(page.body.trim(), origin) + "\n";
}

/**
 * /llms.txt (https://llmstxt.org): the site title, a one-line summary, then
 * each page as a link to its markdown copy, grouped by nav group. Pages that
 * are in no group come last.
 */
export function buildLlmsTxt(pages: ExportPage[], nav: ExportNavGroup[], origin = SITE_ORIGIN): string {
  const byPath = new Map(pages.map((p) => [p.path, p]));
  const listed = new Set<string>();
  const line = (p: ExportPage) => `- [${p.title}](${origin}${markdownUrl(p.path)})${p.description ? `: ${p.description}` : ""}`;
  const out = [`# ${SITE_TITLE}`, "", `> ${SITE_SUMMARY}`, ""];
  for (const group of nav) {
    const items = group.pages.flatMap((path) => (byPath.has(path) && !listed.has(path) ? [byPath.get(path)!] : []));
    if (!items.length) continue;
    out.push(`## ${group.title}`, "");
    for (const p of items) {
      listed.add(p.path);
      out.push(line(p));
    }
    out.push("");
  }
  const rest = pages.filter((p) => !listed.has(p.path)).sort((a, b) => a.path.localeCompare(b.path));
  if (rest.length) out.push("## Other pages", "", ...rest.map(line), "");
  return out.join("\n");
}

/** /llms-full.txt: every page's markdown copy, in nav order, then the rest. */
export function buildLlmsFull(pages: ExportPage[], nav: ExportNavGroup[], origin = SITE_ORIGIN): string {
  const order = [...new Set(nav.flatMap((g) => g.pages))];
  const rank = new Map(order.map((p, i) => [p, i]));
  const sorted = [...pages].sort((a, b) => (rank.get(a.path) ?? Infinity) - (rank.get(b.path) ?? Infinity) || a.path.localeCompare(b.path));
  return [`# ${SITE_TITLE}`, "", `> ${SITE_SUMMARY}`, "", ...sorted.map((p) => pageMarkdown(p, origin))].join("\n\n");
}

/**
 * The nav groups' titles and page paths, read from the source of
 * src/docs/nav.ts. The plugin runs in Node, where nav.ts cannot be imported
 * (it reads a virtual module and uses import.meta.glob). A unit test checks
 * this against the real NAV.
 */
export function parseNavSource(source: string): ExportNavGroup[] {
  const start = source.indexOf("export const NAV");
  if (start < 0) return [];
  const end = source.indexOf("\n];", start);
  const body = source.slice(start, end < 0 ? undefined : end);
  const groups: ExportNavGroup[] = [];
  for (const m of body.matchAll(/\btitle:\s*"([^"]+)"[\s\S]*?\bpages:\s*\[([^\]]*)\]/g)) {
    groups.push({ title: m[1], pages: [...m[2].matchAll(/"([^"]*)"/g)].map((p) => p[1]) });
  }
  return groups;
}
