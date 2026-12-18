/**
 * The docs: pages are markdown files under src/docs/pages, routed at
 * /docs/<path> (index.md at the folder's path). The nav below sets their
 * order and groups; titles and descriptions come from each page's frontmatter.
 */
import type { Component } from "vue";
import frontmatterData from "virtual:docs-frontmatter";

export interface Frontmatter {
  title: string;
  description?: string;
  /** Shown above the title, e.g. the log source the page is about */
  badges?: string[];
}

export interface NavGroup {
  title: string;
  /** Page paths, as routed under /docs ("" is /docs itself) */
  pages: string[];
}

export const NAV: NavGroup[] = [
  { title: "Start here", pages: ["", "first-rule", "testing"] },
  { title: "Splunk", pages: ["splunk", "splunk/windows", "splunk/late-events"] },
  { title: "Elastic", pages: ["elastic", "elastic/agent"] },
  { title: "Grafana Loki", pages: ["loki"] },
  { title: "SQLite", pages: ["sqlite"] },
  { title: "Microsoft Defender", pages: ["defender"] },
];

const components = import.meta.glob<Component>("./pages/**/*.md", { import: "default" });
const frontmatters = frontmatterData as Record<string, Frontmatter>;

/** "./pages/splunk/index.md" → "splunk"; "./pages/index.md" → "" */
const toPath = (file: string) => file.replace(/^\.\/pages\//, "").replace(/\.md$/, "").replace(/(^|\/)index$/, "");

export interface DocPage {
  path: string;
  url: string;
  file: string;
  load: () => Promise<Component>;
  frontmatter: Frontmatter;
  group?: string;
}

export const PAGES: DocPage[] = Object.keys(components).map((file) => {
  const path = toPath(file);
  return {
    path,
    url: path ? `/docs/${path}` : "/docs",
    file,
    load: components[file],
    frontmatter: frontmatters[file] ?? { title: path },
    group: NAV.find((g) => g.pages.includes(path))?.title,
  };
});

const byPath = new Map(PAGES.map((p) => [p.path, p]));

/** The nav with its pages resolved (pages missing a file are left out). */
export const NAV_PAGES = NAV.map((group) => ({
  ...group,
  items: group.pages.flatMap((path) => (byPath.has(path) ? [byPath.get(path)!] : [])),
}));

/** Pages in reading order, for previous / next links. */
export const ORDER: DocPage[] = NAV_PAGES.flatMap((g) => g.items);

export function pageFor(url: string): DocPage | undefined {
  const path = url.replace(/^\/docs\/?/, "").replace(/\/$/, "");
  return byPath.get(path);
}
