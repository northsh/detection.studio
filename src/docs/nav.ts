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
  /** An icon from src/docs/icons.ts, shown in the page header */
  icon?: string;
  /** Shown above the title, e.g. the log source the page is about */
  badges?: string[];
}

export interface NavGroup {
  title: string;
  /** An icon from src/docs/icons.ts */
  icon: string;
  /** Page paths, as routed under /docs ("" is /docs itself) */
  pages: string[];
  /** A SIEM track: its pages show the SIEM's logo in their header */
  brand?: boolean;
  /** The group's colour (any CSS colour): header label, tile and backdrop glow */
  accent?: string;
}

export const NAV: NavGroup[] = [
  { title: "Start here", icon: "start", pages: ["", "first-rule", "testing"] },
  { title: "Why Sigma", icon: "why", accent: "#c026d3", pages: ["why", "why/ai"] },
  { title: "Method", icon: "target", accent: "#d97706", pages: ["method", "method/robustness"] },
  { title: "Rule packs", icon: "book", accent: "#0284c7", pages: ["packs", "packs/managing", "packs/sources", "packs/community"] },
  {
    title: "Digging deeper",
    icon: "hunt",
    accent: "#e11d48",
    pages: ["deeper/encoded", "deeper/obfuscation", "deeper/renamed", "deeper/masquerading", "deeper/spraying", "deeper/egress"],
  },
  { title: "Sources", icon: "onboard", accent: "#14b8a6", pages: ["sources", "sources/aws"] },
  { title: "Beyond the SIEM", icon: "edge", accent: "#f38020", pages: ["edge/cloudflare"] },
  { title: "Pipelines", icon: "pipeline", accent: "#8b5cf6", pages: ["pipelines", "pipelines/filters", "pipelines/scope"] },
  { title: "Splunk", icon: "splunk", pages: ["splunk", "splunk/windows", "splunk/late-events", "splunk/tuning"], brand: true, accent: "#65a637" },
  { title: "Elastic", icon: "elastic", pages: ["elastic", "elastic/agent", "elastic/tuning", "elastic/elastalert"], brand: true, accent: "#00a9a0" },
  { title: "Grafana Loki", icon: "loki", pages: ["loki"], brand: true, accent: "#f46800" },
  { title: "SQLite", icon: "sqlite", pages: ["sqlite"], brand: true, accent: "#0f80cc" },
  { title: "Microsoft", icon: "defender", pages: ["defender", "defender/hunting", "sentinel", "sentinel/tuning"], brand: true, accent: "#0078d4" },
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
  /** The nav group the page belongs to */
  navGroup?: NavGroup;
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
    navGroup: NAV.find((g) => g.pages.includes(path)),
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
