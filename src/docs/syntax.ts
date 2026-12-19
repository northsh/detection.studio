/**
 * The docs' markdown syntax that both the build (markdown.ts, vite.config.ts)
 * and the browser (the Studio's docs examples, lib/docsExamples) read: fence
 * info strings and heading ids. Pure, with no Node or Shiki imports.
 */

/** The slug markdown-it-anchor gives a heading (vite.config.ts uses the same rule) */
export const slugify = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-");

/** A heading's text as the page shows it: markdown and HTML removed, apostrophes curled */
export function headingText(md: string): string {
  return md
    .replace(/<[^>]+>/g, "")
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]*)`/g, "$1")
    .replace(/(\*\*|__|\*|_)(\S[^*_]*?)\1/g, "$2")
    .replace(/\\([|*_`\[\]])/g, "$1")
    .replace(/(\w)'(\w)/g, "$1\u2019$2")
    .trim();
}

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
