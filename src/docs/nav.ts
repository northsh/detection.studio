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
  /** Target specs of the page's live blocks, read from the markdown at build time */
  targets?: string[];
  /** The page's h2 and h3, read from the markdown at build time */
  toc?: { id: string; text: string; level: number }[];
}

export interface NavGroup {
  /** Starts one of the six top-level sections, with this heading above it */
  section?: string;
  /** The group's name, shown above its pages. For a flat group, the section's name */
  title: string;
  /** An icon from src/docs/icons.ts */
  icon: string;
  /** Page paths, as routed under /docs ("" is /docs itself) */
  pages: string[];
  /** List the pages straight under the section heading, with no group header */
  flat?: boolean;
  /** A parent article: the group's name links to this page, and its pages sit under it */
  page?: string;
  /** A platform guide: its page shows the platform's logo in the header */
  brand?: boolean;
  /** The group's colour (any CSS colour): header label, nav tile, active link and backdrop glow */
  accent?: string;
  /** Folded in the nav until the reader opens it or the current page is in it */
  collapsible?: boolean;
  /** Show each page's frontmatter icon (vendor logos) beside its link */
  logos?: boolean;
}

/**
 * Six sections, at most two levels below each (plans/docs-restructure.md, with the user's later changes: "Basics" for Detection engineering, Platforms after Digging deeper).
 * Paths with no markdown file yet are left out of the nav until the page exists.
 */
export const NAV: NavGroup[] = [
  {
    section: "Getting started",
    title: "Getting started",
    flat: true,
    icon: "start",
    pages: ["", "methodology", "studio", "first-detection", "sigma", "changelog"],
  },
  {
    section: "Basics",
    title: "Telemetry",
    icon: "onboard",
    accent: "#e11d48",
    pages: ["log-collection", "schemas", "data-quality"],
  },
  {
    title: "Basics",
    flat: true,
    icon: "target",
    accent: "#e11d48",
    pages: ["writing", "filtering", "testing", "coverage"],
  },
  {
    title: "Detection as code",
    page: "detection-as-code",
    icon: "book",
    accent: "#e11d48",
    pages: ["detection-as-code/rule-packs", "detection-as-code/deployment"],
  },
  { title: "Basics", flat: true, icon: "target", accent: "#e11d48", pages: ["health", "scoring"] },
  {
    section: "Digging deeper",
    title: "Digging deeper",
    flat: true,
    icon: "test",
    accent: "#4f46e5",
    pages: ["behaviour", "baselining", "thresholds", "correlation", "enrichment", "time", "resilience"],
  },
  {
    section: "Platforms",
    title: "Platforms",
    flat: true,
    logos: true,
    icon: "hunt",
    accent: "#0ea5e9",
    pages: ["platforms"],
  },
  { title: "Splunk", flat: true, logos: true, icon: "splunk", brand: true, accent: "#65a637", pages: ["splunk"] },
  { title: "Elastic", flat: true, logos: true, icon: "elastic", brand: true, accent: "#00a9a0", pages: ["elastic"] },
  { title: "Microsoft", flat: true, logos: true, icon: "defender", brand: true, accent: "#0078d4", pages: ["sentinel", "defender"] },
  {
    title: "Platforms",
    flat: true,
    logos: true,
    icon: "hunt",
    accent: "#0ea5e9",
    pages: ["secops", "crowdstrike", "sentinelone", "loki", "datalake", "sqlite", "edge/cloudflare"],
  },
  {
    section: "Log sources",
    title: "Identity providers",
    logos: true,
    icon: "shield",
    accent: "#0d9488",
    pages: ["sources/okta", "sources/entra-id", "sources/google-workspace"],
  },
  {
    title: "Cloud and code",
    logos: true,
    icon: "cloud",
    accent: "#0d9488",
    pages: ["sources/aws", "sources/github"],
  },
  {
    section: "Techniques",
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
    title: "Advanced tradecraft",
    page: "advanced",
    collapsible: true,
    icon: "shield",
    accent: "#d97706",
    pages: ["advanced/volt-typhoon", "advanced/midnight-blizzard", "advanced/delegation-abuse", "advanced/sccm-abuse", "advanced/esxi-ransomware"],
  },
  {
    title: "Detection research",
    collapsible: true,
    icon: "target",
    accent: "#d97706",
    pages: ["advanced/ntsvcs-lateral-movement"],
  },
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
  /** The top-level section the page is in, for breadcrumbs */
  section?: string;
}

/** The group a path belongs to, as a page in it or as its parent article */
const groupOf = (path: string) => NAV.find((g) => g.page === path || g.pages.includes(path));
/** The section heading above each group: the last one set at or before it */
const sectionOf = (group?: NavGroup) => {
  if (!group) return undefined;
  for (let i = NAV.indexOf(group); i >= 0; i--) if (NAV[i].section) return NAV[i].section;
};

export const PAGES: DocPage[] = Object.keys(components).map((file) => {
  const path = toPath(file);
  return {
    path,
    url: path ? `/docs/${path}` : "/docs",
    file,
    load: components[file],
    frontmatter: frontmatters[file] ?? { title: path },
    group: groupOf(path)?.title,
    navGroup: groupOf(path),
    section: sectionOf(groupOf(path)),
  };
});

const byPath = new Map(PAGES.map((p) => [p.path, p]));

/** The nav with its pages resolved (pages missing a file are left out). */
export const NAV_PAGES = NAV.map((group) => ({
  ...group,
  /** The parent article, when the group has one and its page exists */
  parent: group.page !== undefined ? byPath.get(group.page) : undefined,
  items: group.pages.flatMap((path) => (byPath.has(path) ? [byPath.get(path)!] : [])),
}));

/** The six sections, each with its groups in order */
export const NAV_SECTIONS = NAV_PAGES.reduce<{ title: string; groups: (typeof NAV_PAGES)[number][] }[]>((out, group) => {
  if (group.section || !out.length) out.push({ title: group.section ?? group.title, groups: [] });
  out[out.length - 1].groups.push(group);
  return out;
}, []);

/** Pages in reading order, for previous / next links. */
export const ORDER: DocPage[] = NAV_PAGES.flatMap((g) => (g.parent ? [g.parent, ...g.items] : g.items));

export function pageFor(url: string): DocPage | undefined {
  const path = url.replace(/^\/docs\/?/, "").replace(/\/$/, "");
  return byPath.get(path);
}

/**
 * Pages merged into others: old path → new path and anchor, kept so old links still land.
 * An "old#anchor" key sends one section of a removed page to where it moved.
 */
export const REDIRECTS: Record<string, string> = {
  anatomy: "sigma",
  "anatomy#model-written-rules": "writing#model-written-rules",
  "anatomy#catching-it-before-deployment": "writing#catching-it-before-deployment",
  "anatomy#grounding-the-model": "writing#grounding-the-model",
  "first-rule": "first-detection#root-console-sign-in",
  quirks: "schemas#language-quirks",
  setup: "platforms#platform-setups",
  "splunk/tuning": "splunk#data-models-and-tstats",
  "packs/managing": "detection-as-code#repository-layout",
  "elastic/tuning": "elastic",
  "late-events": "time#late-events",
  "method/baselines": "baselining#baselining-a-behaviour-rule",
  "method/weak-signals": "correlation#chaining-weak-signals",
  "method/anomaly-scoring": "baselining#scoring-anomalies-in-python",
  "method/robustness": "behaviour#scoring-rules",
  method: "behaviour",
  "method/start": "detection-as-code",
  "method/scoring": "scoring",
  "method/coverage": "log-collection#choosing-sources-by-technique",
  "principles/fields": "data-quality",
  "principles/measure": "testing",
  "principles/tuning": "filtering",
  "principles/ownership": "detection-as-code",
  "setup/managed": "platforms#platform-setups",
  "setup/hybrid": "platforms#platform-setups",
  "setup/self-built": "platforms#platform-setups",
  "why/ai": "writing#model-written-rules",
  "pipelines/scope": "schemas#settings-per-rule",
  "packs/sources": "detection-as-code/rule-packs#other-rule-sources",
  "packs/community": "detection-as-code/rule-packs#other-rule-sources",
  "splunk/windows": "splunk#windows-data-in-splunk",
  "splunk/late-events": "time#late-events",
  "elastic/agent": "elastic#ecs-fields",
  "elastic/elastalert": "elastic#elastalert-or-elastic-security",
  "defender/hunting": "defender#two-processes-per-row",
  "sentinel/tuning": "sentinel#schedule-and-late-events",
  prologue: "",
  introduction: "",
  why: "sigma",
  pipelines: "schemas",
  "pipelines/filters": "filtering",
  principles: "coverage",
  "principles/attackers": "behaviour#choosing-behaviours-from-reports",
  "principles/collection": "log-collection#choosing-sources-by-technique",
  "principles/source-health": "data-quality",
  "principles/behaviour": "behaviour",
  "principles/testing": "testing",
  "principles/prevention": "resilience",
  "operating-model": "detection-as-code",
  "operating-model/scoring": "scoring",
  packs: "detection-as-code/rule-packs",
  ci: "detection-as-code/deployment",
  sources: "log-collection",
  "operating-model#platform-setups": "platforms#platform-setups",
  "operating-model#managed-platform": "platforms#managed-platform",
  "operating-model#hybrid-siem": "platforms#hybrid-siem",
  "operating-model#roll-your-own": "platforms#roll-your-own",
  "introduction#one-rule-five-languages": "sigma#one-rule-five-languages",
  "introduction#logsource": "sigma#logsource",
  "introduction#selections-and-modifiers": "sigma#selections-and-modifiers",
  "introduction#condition-and-metadata": "sigma#condition",
  "introduction#your-first-rule": "first-detection#root-console-sign-in",
  "introduction#prove-it-with-events": "first-detection#prove-it-with-events",
  "introduction#exclude-false-positives": "first-detection#exclude-false-positives",
  "introduction#rules-that-stay-silent": "first-detection#rules-that-stay-silent",
  "prologue#the-job": "#scope",
  "prologue#agents-on-the-other-side": "#scope",
  "prologue#models-writing-the-queries": "#scope",
  "prologue#more-logs-than-anyone-reads": "#scope",
  "prologue#unchanged-since-2013": "methodology#threat-modelling",
  "prologue#habits-that-keep-detections-honest": "methodology",
  "sources#reading-the-diagrams": "log-collection#reading-the-path-diagrams",
  "sources#pages-per-source": "log-collection#source-guides",
  "sources#cloudtrail-pipelines-per-siem": "schemas#cloud-logs-per-siem",
  "principles/source-health#one-rule-three-schemas": "schemas#one-rule-three-schemas",
  "principles/source-health#a-baseline-per-source": "data-quality#a-baseline-per-source",
  "principles/behaviour#baselining-a-behaviour-rule": "baselining#baselining-a-behaviour-rule",
  "principles/behaviour#stack-counting-the-fleet": "baselining#stack-counting-the-fleet",
  "principles/behaviour#approving-by-process-name": "baselining#approving-by-process-name",
  "principles/behaviour#approving-by-path-and-account": "baselining#approving-by-path-and-account",
  "principles/behaviour#testing-the-read-bit": "writing#testing-bits-in-a-mask",
  "principles/behaviour#brokered-lsass-handles": "writing#brokered-lsass-handles",
  "principles/behaviour#choosing-the-key": "writing#choosing-the-key",
  "principles/attackers#one-report-scored": "behaviour#scoring-a-threat-report",
  "operating-model/scoring#chaining-weak-signals": "correlation#chaining-weak-signals",
  "operating-model/scoring#scoring-anomalies-in-python": "baselining#scoring-anomalies-in-python",
  "principles/source-health#late-events": "time#late-events",
  "principles/source-health#lag-against-the-look-back": "time#lag-against-the-look-back",
  "principles/source-health#timestamps-in-the-future": "time#timestamps-in-the-future",
  "operating-model#owning-efficacy": "detection-as-code#models-and-agents",
  "packs#repository-layout": "detection-as-code#repository-layout",
  "packs#ownership-and-review": "detection-as-code#ownership-and-review",
  "packs#tune-without-editing": "filtering#tune-without-editing",
  "packs#the-tuned-filter": "filtering#the-tuned-filter",
  "packs#a-rule-that-matches-nothing": "writing#a-rule-that-matches-nothing",
  "packs#fixing-the-modifier": "writing#fixing-the-modifier",
  "packs#a-rule-that-matches-too-much": "writing#a-rule-that-matches-too-much",
  "packs#fixing-the-condition": "writing#fixing-the-condition",
  "introduction#sigma-cli-on-your-machine": "detection-as-code/deployment#sigma-cli-on-your-machine",
  "ci#true-positives": "detection-as-code/deployment#events-to-test-with",
  "principles/source-health#a-canary-on-a-managed-platform": "health#a-canary-on-a-managed-platform",
  "principles/testing#rerunning-every-week": "health#rerunning-every-week",
  "introduction#a-reason-for-each-rule": "detection-as-code",
  "principles#principles-and-their-pages": "methodology",
};
