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
  /** Starts a new section of the nav, with this heading above the group */
  section?: string;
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
  { title: "Start here", icon: "start", pages: ["", "first-rule", "testing", "why", "why/ai"] },
  {
    title: "Your environment",
    icon: "pipeline",
    accent: "#8b5cf6",
    pages: ["pipelines", "pipelines/filters", "pipelines/scope", "sources", "sources/aws"],
  },
  {
    title: "Writing robust rules",
    icon: "target",
    accent: "#e11d48",
    pages: ["method", "method/robustness", "deeper/encoded", "deeper/obfuscation", "deeper/renamed", "deeper/masquerading", "deeper/spraying", "deeper/egress"],
  },
  {
    title: "Digging deeper",
    icon: "hunt",
    accent: "#d97706",
    pages: [
      "deeper/baselines",
      "deeper/weak-signals",
      "deeper/honeytokens",
      "deeper/lineage",
      "deeper/metadata-credentials",
      "deeper/secrets-sweeps",
      "deeper/identity-grouping",
      "deeper/machine-speed",
      "deeper/agent-banners",
      "deeper/hallucinations",
      "deeper/anomaly-scoring",
    ],
  },
  { title: "Running detections", icon: "book", accent: "#0284c7", pages: ["packs", "packs/managing", "ci", "packs/sources", "packs/community"] },
  { section: "SIEM guides", title: "Splunk", icon: "splunk", pages: ["splunk", "splunk/windows", "splunk/late-events", "splunk/tuning"], brand: true, accent: "#65a637" },
  { title: "Elastic", icon: "elastic", pages: ["elastic", "elastic/agent", "elastic/tuning", "elastic/elastalert"], brand: true, accent: "#00a9a0" },
  { title: "Microsoft", icon: "defender", pages: ["defender", "defender/hunting", "sentinel", "sentinel/tuning"], brand: true, accent: "#0078d4" },
  { title: "Other targets", icon: "edge", accent: "#f46800", pages: ["loki", "sqlite", "edge/cloudflare"] },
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
