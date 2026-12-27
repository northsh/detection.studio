/**
 * A small page per rule at /rules/<id>.html, with the title, description and
 * image that a chat or a social site shows for a link. Those read no
 * JavaScript, so they see every /browser?ruleId=... as the same page. A person
 * is sent on to the rule in the browser.
 *
 * scripts/rule-pages.ts writes the pages and their images after a deploy.
 */
import { SITE_ORIGIN } from "./sitemap.ts";

/** Everything here belongs to scripts/rule-pages.ts. scripts/bunny-prune.mjs leaves it alone */
export const RULE_PAGES_DIR = "rules";

const isId = (id: string) => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id);
export const hasRulePage = (rule: { id: string }) => isId(rule.id);
export const rulePageUrl = (id: string) => `${SITE_ORIGIN}/${RULE_PAGES_DIR}/${id}.html`;

/** The link to share: only the live site has the pages, so anywhere else it is the address as it stands */
export const ruleShareUrl = (rule: { id: string } | null, here: URL): string =>
  rule && hasRulePage(rule) && here.origin === SITE_ORIGIN ? rulePageUrl(rule.id) : here.href;

/** Titles and descriptions come from other people's repositories */
const escape = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const oneLine = (text: string, max: number) => {
  const line = text.replace(/\s+/g, " ").trim();
  return line.length > max ? `${line.slice(0, max - 1).trimEnd()}…` : line;
};

export function rulePageHtml(rule: { id: string; title: string; description: string }, publisher: string): string {
  if (!isId(rule.id)) throw new Error(`${rule.title}: ${rule.id} is no rule id`);
  const title = escape(oneLine(rule.title, 120));
  const description = escape(oneLine(rule.description, 200) || `A Sigma rule published by ${publisher}`);
  const url = rulePageUrl(rule.id);
  const image = url.replace(/html$/, "png");
  const target = `/browser?ruleId=${rule.id}`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} | detection.studio</title>
<meta name="description" content="${description}">
<meta name="robots" content="noindex">
<meta property="og:type" content="article">
<meta property="og:site_name" content="Detection Studio">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${image}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${title}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${description}">
<meta name="twitter:image" content="${image}">
<meta name="color-scheme" content="dark light">
<script>location.replace("${target}")</script>
</head>
<body>
<h1>${title}</h1>
<p>${description}</p>
<p><a href="${target}">Open the rule</a></p>
</body>
</html>
`;
}
