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
  /** ATT&CK technique IDs the page detects ("T1003.006"), listed in the docs map on the home page */
  attack?: string[];
  /** Minutes to read the page, worked out from the markdown at build time */
  minutes?: number;
  /** The page's h2 and h3, read from the markdown at build time */
  toc?: { id: string; text: string; level: number }[];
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
  /** The group's colour (any CSS colour): header label, nav tile, active link and backdrop glow */
  accent?: string;
  /** Folded in the nav unless the current page is in the group */
  collapsible?: boolean;
}

export const NAV: NavGroup[] = [
  { title: "Start here", icon: "start", pages: ["", "prologue"] },
  { title: "Getting started", icon: "rule", pages: ["introduction", "why"] },
  {
    title: "Basics",
    icon: "pipeline",
    accent: "#a78bfa",
    pages: ["pipelines", "pipelines/filters"],
  },
  {
    section: "First principles",
    title: "First principles",
    icon: "target",
    accent: "#e11d48",
    pages: [
      "principles",
      "principles/attackers",
      "principles/collection",
      "principles/source-health",
      "principles/behaviour",
      "principles/testing",
      "principles/prevention",
    ],
  },
  {
    title: "Operating model",
    icon: "book",
    accent: "#e11d48",
    pages: ["operating-model", "operating-model/scoring"],
  },
  {
    title: "Running detections",
    icon: "book",
    accent: "#0284c7",
    pages: ["packs", "ci"],
  },
  {
    section: "Log sources",
    title: "Collecting logs",
    icon: "onboard",
    accent: "#0d9488",
    pages: ["sources"],
  },
  {
    title: "Identity providers",
    icon: "shield",
    accent: "#0d9488",
    pages: ["sources/okta", "sources/entra-id", "sources/google-workspace"],
  },
  {
    title: "Cloud and code",
    icon: "cloud",
    accent: "#0d9488",
    pages: ["sources/aws", "sources/github"],
  },
  {
    section: "Digging deeper",
    title: "Initial access",
    collapsible: true,
    icon: "target",
    accent: "#d97706",
    pages: ["deeper/office-child-processes", "deeper/iso-lnk-delivery", "deeper/clickfix"],
  },
  {
    title: "Execution",
    collapsible: true,
    icon: "hunt",
    accent: "#d97706",
    pages: [
      "deeper/encoded",
      "deeper/windash",
      "deeper/lolbin-downloads",
      "deeper/obfuscation",
      "deeper/renamed",
      "deeper/masquerading",
      "deeper/lineage",
      "deeper/dll-sideloading",
    ],
  },
  {
    title: "Persistence and lateral movement",
    collapsible: true,
    icon: "windows",
    accent: "#d97706",
    pages: [
      "deeper/run-keys",
      "deeper/com-hijacking",
      "deeper/scheduled-tasks",
      "deeper/bits-jobs",
      "deeper/wmi-subscriptions",
      "deeper/remote-services",
      "deeper/wmi-execution",
      "deeper/pass-the-hash",
      "deeper/rdp-tunnelling",
      "deeper/named-pipes",
    ],
  },
  {
    title: "Privilege escalation",
    collapsible: true,
    icon: "shield",
    accent: "#d97706",
    pages: ["deeper/uac-bypass", "deeper/accessibility-features"],
  },
  {
    title: "Credential access",
    collapsible: true,
    icon: "shield",
    accent: "#d97706",
    pages: [
      "deeper/spraying",
      "deeper/kerberoasting",
      "deeper/asrep-roasting",
      "deeper/dcsync",
      "deeper/hive-dumps",
      "deeper/ntds",
      "deeper/honeytokens",
      "deeper/secrets-sweeps",
      "deeper/metadata-credentials",
      "deeper/ldap-recon",
      "deeper/adcs-abuse",
      "deeper/shadow-credentials",
      "deeper/coercion",
    ],
  },
  {
    title: "Evasion and impact",
    collapsible: true,
    icon: "target",
    accent: "#d97706",
    pages: [
      "deeper/log-tampering",
      "deeper/time-tampering",
      "deeper/ntp-hijacking",
      "deeper/silent-hosts",
      "deeper/edr-silencing",
      "deeper/defender-tampering",
      "deeper/byovd",
      "deeper/shadow-copies",
    ],
  },
  {
    title: "Network and cloud",
    collapsible: true,
    icon: "cloud",
    accent: "#d97706",
    pages: ["deeper/egress", "deeper/dns-tunnelling", "deeper/identity-grouping", "deeper/cloudtrail-stopped", "deeper/kubernetes-exec"],
  },
  {
    title: "Identity and SaaS",
    collapsible: true,
    icon: "shield",
    accent: "#d97706",
    pages: [
      "deeper/iam-persistence",
      "deeper/mfa-fatigue",
      "deeper/saas-hunting",
      "deeper/oauth-consent",
      "deeper/device-code-phishing",
      "deeper/inbox-rules",
      "deeper/golden-saml",
    ],
  },
  {
    title: "Linux and containers",
    collapsible: true,
    icon: "stream",
    accent: "#d97706",
    pages: ["deeper/cron-persistence", "deeper/ssh-keys", "deeper/reverse-shells", "deeper/ld-preload", "deeper/container-escape"],
  },
  {
    title: "Agent-driven intrusions",
    collapsible: true,
    icon: "agent",
    accent: "#d97706",
    pages: ["deeper/machine-speed", "deeper/agent-banners", "deeper/hallucinations"],
  },
  {
    section: "Advanced",
    title: "Advanced techniques",
    icon: "test",
    accent: "#4f46e5",
    pages: ["advanced"],
  },
  {
    title: "Nation-state tradecraft",
    icon: "shield",
    accent: "#4f46e5",
    pages: ["advanced/volt-typhoon", "advanced/midnight-blizzard", "advanced/delegation-abuse"],
  },
  {
    title: "Infrastructure takeover",
    icon: "windows",
    accent: "#4f46e5",
    pages: ["advanced/sccm-abuse", "advanced/esxi-ransomware"],
  },
  {
    title: "Lateral movement research",
    icon: "target",
    accent: "#4f46e5",
    pages: ["advanced/ntsvcs-lateral-movement"],
  },
  {
    section: "SIEM guides",
    title: "Splunk",
    collapsible: true,
    icon: "splunk",
    pages: ["splunk"],
    brand: true,
    accent: "#65a637",
  },
  {
    title: "Elastic",
    collapsible: true,
    icon: "elastic",
    pages: ["elastic"],
    brand: true,
    accent: "#00a9a0",
  },
  {
    title: "Microsoft",
    collapsible: true,
    icon: "defender",
    pages: ["defender", "sentinel"],
    brand: true,
    accent: "#0078d4",
  },
  {
    title: "Other SIEMs",
    collapsible: true,
    icon: "hunt",
    accent: "#f46800",
    pages: ["crowdstrike", "secops", "sentinelone", "loki"],
  },
  {
    title: "Lakes and edge",
    collapsible: true,
    icon: "database",
    accent: "#0ea5e9",
    pages: ["datalake", "sqlite", "edge/cloudflare"],
  },
  { section: "About", title: "Changelog", icon: "clock", pages: ["changelog"] },
];

const components = import.meta.glob<Component>("./pages/**/*.md", {
  import: "default",
});
const frontmatters = frontmatterData as Record<string, Frontmatter>;

/** "./pages/splunk/index.md" → "splunk"; "./pages/index.md" → "" */
const toPath = (file: string) =>
  file
    .replace(/^\.\/pages\//, "")
    .replace(/\.md$/, "")
    .replace(/(^|\/)index$/, "");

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
  "first-rule": "introduction#your-first-rule",
  quirks: "pipelines#language-quirks",
  setup: "operating-model#platform-setups",
  "splunk/tuning": "splunk#data-models-and-tstats",
  "packs/managing": "packs#repository-layout",
  "elastic/tuning": "elastic",
  "late-events": "principles/source-health#late-events",
  "method/baselines": "principles/behaviour#baselining-a-behaviour-rule",
  "method/weak-signals": "operating-model/scoring#chaining-weak-signals",
  "method/anomaly-scoring": "operating-model/scoring#scoring-anomalies-in-python",
  testing: "introduction#prove-it-with-events",
  "method/robustness": "principles/behaviour#scoring-rules",
  method: "principles/behaviour",
  "method/start": "operating-model",
  "method/scoring": "operating-model/scoring",
  "method/coverage": "principles/collection",
  "principles/fields": "principles/source-health",
  "principles/measure": "principles/testing",
  "principles/tuning": "pipelines/filters",
  "principles/ownership": "operating-model",
  "setup/managed": "operating-model#platform-setups",
  "setup/hybrid": "operating-model#platform-setups",
  "setup/self-built": "operating-model#platform-setups",
  "why/ai": "why#model-written-rules",
  "pipelines/scope": "pipelines#settings-per-rule",
  "packs/sources": "packs#other-rule-sources",
  "packs/community": "packs#community-platforms",
  "splunk/windows": "splunk#windows-field-names",
  "splunk/late-events": "principles/source-health#late-events",
  "elastic/agent": "elastic#ecs-fields",
  "elastic/elastalert": "elastic#elastalert-or-elastic-security",
  "defender/hunting": "defender#two-processes-per-row",
  "sentinel/tuning": "sentinel#schedule-and-late-events",
};
