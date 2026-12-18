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
  { title: "Start here", icon: "start", pages: ["", "first-rule", "why"] },
  {
    title: "Your environment",
    icon: "pipeline",
    accent: "#8b5cf6",
    pages: ["pipelines", "sources"],
  },
  {
    title: "Writing robust rules",
    icon: "target",
    accent: "#e11d48",
    pages: ["method", "deeper/encoded", "deeper/renamed", "deeper/spraying", "deeper/egress"],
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
  { title: "Running detections", icon: "book", accent: "#0284c7", pages: ["packs", "packs/managing", "ci"] },
  { section: "SIEM guides", title: "Splunk", icon: "splunk", pages: ["splunk", "splunk/tuning"], brand: true, accent: "#65a637" },
  { title: "Elastic", icon: "elastic", pages: ["elastic", "elastic/tuning"], brand: true, accent: "#00a9a0" },
  { title: "Microsoft", icon: "defender", pages: ["defender", "sentinel"], brand: true, accent: "#0078d4" },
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

/** Pages merged into others: old path → new path and anchor, kept so old links still land. */
export const REDIRECTS: Record<string, string> = {
  "testing": "first-rule#prove-it-with-events",
  "why/ai": "why#when-a-model-writes-it",
  "pipelines/filters": "pipelines#filters-for-exclusions",
  "pipelines/scope": "pipelines#scoping-to-hosts",
  "sources/aws": "sources#cloud-audit-logs",
  "method/robustness": "method#scoring-a-rule",
  "deeper/obfuscation": "deeper/encoded#switches-with-many-spellings",
  "deeper/masquerading": "deeper/renamed#fake-system-processes",
  "packs/sources": "packs#other-rule-sources",
  "packs/community": "packs#community-platforms",
  "splunk/windows": "splunk#windows-field-names",
  "splunk/late-events": "splunk#late-events",
  "elastic/agent": "elastic#ecs-fields",
  "elastic/elastalert": "elastic#elastalert-or-elastic-security",
  "defender/hunting": "defender#two-processes-per-row",
  "sentinel/tuning": "sentinel#schedule-and-late-events",
};
