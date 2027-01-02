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
}

export interface NavGroup {
  /** Starts one of the seven top-level sections, with this heading above it */
  section?: string;
  /** The section heading's icon, on the group that starts the section */
  sectionIcon?: string;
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
 * Seven sections, at most two levels below each.
 * Paths with no markdown file yet are left out of the nav until the page exists.
 */
export const NAV: NavGroup[] = [
  {
    section: "Getting started",
    sectionIcon: "start",
    title: "Getting started",
    flat: true,
    icon: "start",
    pages: ["", "methodology", "studio", "first-detection"],
  },
  {
    section: "The Basics",
    sectionIcon: "basics",
    title: "The Basics",
    flat: true,
    icon: "target",
    accent: "#16a34a",
    pages: [
      "deeper/windash",
      "deeper/encoded",
      "command-line-matching",
      "executable-identity",
      "process-relationships",
      "field-availability",
      "filtering",
      "testing",
    ],
  },
  {
    section: "Digging deeper",
    sectionIcon: "deeper",
    title: "Digging deeper",
    flat: true,
    icon: "test",
    accent: "#e11d48",
    pages: ["behaviour", "thresholds", "baselining", "correlation", "enrichment", "sign-in-locations", "time", "resilience"],
  },
  {
    section: "Detection engineering",
    sectionIcon: "engineering",
    title: "Coverage",
    page: "coverage",
    icon: "target",
    accent: "#0d9488",
    pages: ["coverage/scoping", "coverage/telemetry", "coverage/log-costs", "coverage/effectiveness"],
  },
  {
    title: "Data quality",
    icon: "onboard",
    accent: "#0d9488",
    pages: ["data-quality/field-mapping", "data-quality/validation"],
  },
  {
    title: "Detection as code",
    page: "detection-as-code",
    icon: "book",
    accent: "#0d9488",
    pages: ["detection-as-code/rule-packs", "detection-as-code/testing", "detection-as-code/deployment"],
  },
  { title: "Detection engineering", flat: true, icon: "target", accent: "#0d9488", pages: ["health", "scoring"] },
  {
    section: "Labs",
    sectionIcon: "labs",
    title: "Labs",
    flat: true,
    icon: "labs",
    accent: "#db2777",
    pages: ["labs", "labs/kubernetes", "labs/results", "labs/tests", "labs/decision-models"],
  },
  {
    title: "Measured in Labs",
    icon: "test",
    accent: "#db2777",
    pages: ["labs/log-order", "labs/sysmon", "labs/auditd", "labs/kubernetes-sensors", "labs/blind-spots", "labs/engines"],
  },
  {
    section: "Platforms",
    sectionIcon: "platforms",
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
    pages: ["secops", "crowdstrike", "sentinelone", "loki", "datalake", "sqlite", "rsigma", "edge/cloudflare"],
  },
  {
    title: "Log sources",
    logos: true,
    icon: "cloud",
    accent: "#0ea5e9",
    pages: [
      "sources/windows",
      "sources/active-directory",
      "sources/windows-endpoint",
      "sources/windows-channels",
      "sources/linux-macos",
      "sources/servers",
      "sources/okta",
      "sources/okta-hardening",
      "sources/entra-id",
      "sources/microsoft-365",
      "sources/google-workspace",
      "sources/aws",
      "sources/github",
    ],
  },
  {
    section: "Techniques",
    sectionIcon: "techniques",
    title: "Initial access",
    collapsible: true,
    icon: "target",
    accent: "#d97706",
    pages: ["deeper/office-child-processes", "deeper/iso-lnk-delivery", "deeper/clickfix", "deeper/install-scripts"],
  },
  {
    title: "Execution",
    collapsible: true,
    icon: "hunt",
    accent: "#d97706",
    pages: ["deeper/lolbin-downloads", "deeper/obfuscation", "deeper/renamed", "deeper/masquerading", "deeper/lineage", "deeper/dll-sideloading"],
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
      "deeper/snowflake-logins",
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
    title: "macOS",
    collapsible: true,
    icon: "mac",
    accent: "#d97706",
    pages: ["deeper/macos-password-prompts", "deeper/launch-agents"],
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
    accent: "#ea4a1f",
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
export const NAV_SECTIONS = NAV_PAGES.reduce<{ title: string; icon?: string; accent?: string; groups: (typeof NAV_PAGES)[number][] }[]>((out, group) => {
  if (group.section || !out.length) out.push({ title: group.section ?? group.title, icon: group.sectionIcon, accent: group.accent, groups: [] });
  out[out.length - 1].groups.push(group);
  return out;
}, []);

/** Pages in reading order, for previous / next links. */
export const ORDER: DocPage[] = NAV_PAGES.flatMap((g) => (g.parent ? [g.parent, ...g.items] : g.items));

export function pageFor(url: string): DocPage | undefined {
  const path = url.replace(/^\/docs\/?/, "").replace(/\/$/, "");
  return byPath.get(path) ?? byPath.get(REDIRECTS[path]?.split("#")[0] ?? "");
}

/**
 * Pages merged into others: old path → new path and anchor, kept so old links still land.
 * An "old#anchor" key sends one section of a removed page to where it moved.
 */
export const REDIRECTS: Record<string, string> = {
  anatomy: "first-detection#express-the-logic-in-sigma",
  "anatomy#model-written-rules": "testing#model-written-rules",
  "anatomy#catching-it-before-deployment": "testing#catching-it-before-deployment",
  "anatomy#grounding-the-model": "testing#grounding-the-model",
  "first-rule": "first-detection#root-console-sign-in",
  quirks: "data-quality/field-mapping#language-quirks",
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
  "method/coverage": "coverage/scoping#choosing-sources-by-technique",
  "principles/fields": "data-quality/validation",
  "principles/measure": "testing",
  "principles/tuning": "filtering",
  "principles/ownership": "detection-as-code",
  "setup/managed": "platforms#platform-setups",
  "setup/hybrid": "platforms#platform-setups",
  "setup/self-built": "platforms#platform-setups",
  "why/ai": "testing#model-written-rules",
  "pipelines/scope": "data-quality/field-mapping#settings-per-rule",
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
  why: "first-detection#express-the-logic-in-sigma",
  pipelines: "data-quality/field-mapping",
  "pipelines/filters": "filtering",
  principles: "coverage",
  "principles/attackers": "behaviour#choosing-behaviours-from-reports",
  "principles/collection": "coverage/scoping#choosing-sources-by-technique",
  "principles/source-health": "data-quality/validation",
  "principles/behaviour": "behaviour",
  "principles/testing": "testing",
  "principles/prevention": "resilience",
  "operating-model": "detection-as-code",
  "operating-model/scoring": "scoring",
  packs: "detection-as-code/rule-packs",
  ci: "detection-as-code/deployment",
  sources: "coverage/telemetry",
  "sources/windows-security": "sources/windows",
  "operating-model#platform-setups": "platforms#platform-setups",
  "operating-model#managed-platform": "platforms#managed-platform",
  "operating-model#hybrid-siem": "platforms#hybrid-siem",
  "operating-model#roll-your-own": "platforms#roll-your-own",
  "introduction#one-rule-five-languages": "first-detection#one-rule-five-languages",
  "introduction#logsource": "first-detection#logsource",
  "introduction#selections-and-modifiers": "first-detection#selections-and-modifiers",
  "introduction#condition-and-metadata": "first-detection#condition",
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
  "sources#reading-the-diagrams": "coverage/telemetry#reading-the-path-diagrams",
  "sources#pages-per-source": "coverage/telemetry#source-guides",
  "sources#cloudtrail-pipelines-per-siem": "data-quality/field-mapping#cloud-logs-per-siem",
  "principles/source-health#one-rule-three-schemas": "data-quality/field-mapping#one-rule-three-schemas",
  "principles/source-health#a-baseline-per-source": "data-quality/validation#a-baseline-per-source",
  "principles/behaviour#baselining-a-behaviour-rule": "baselining#baselining-a-behaviour-rule",
  "principles/behaviour#stack-counting-the-fleet": "baselining#stack-counting-the-fleet",
  "principles/behaviour#approving-by-process-name": "baselining#approving-by-process-name",
  "principles/behaviour#approving-by-path-and-account": "baselining#approving-by-path-and-account",
  "principles/behaviour#testing-the-read-bit": "field-availability#testing-bits-in-a-mask",
  "principles/behaviour#brokered-lsass-handles": "field-availability#brokered-lsass-handles",
  "principles/behaviour#choosing-the-key": "executable-identity#choosing-the-key",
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
  "packs#a-rule-that-matches-nothing": "command-line-matching#a-rule-that-matches-nothing",
  "packs#fixing-the-modifier": "command-line-matching#fixing-the-modifier",
  "packs#a-rule-that-matches-too-much": "command-line-matching#a-rule-that-matches-too-much",
  "packs#fixing-the-condition": "command-line-matching#fixing-the-condition",
  "introduction#sigma-cli-on-your-machine": "detection-as-code/testing#sigma-cli-on-your-machine",
  "ci#true-positives": "detection-as-code/testing#events-to-test-with",
  "principles/source-health#a-canary-on-a-managed-platform": "health#a-canary-on-a-managed-platform",
  "principles/testing#rerunning-every-week": "health#rerunning-every-week",
  "introduction#a-reason-for-each-rule": "detection-as-code",
  "principles#principles-and-their-pages": "methodology",
  sigma: "first-detection#express-the-logic-in-sigma",
  "sigma#one-rule-five-languages": "first-detection#one-rule-five-languages",
  "sigma#logsource": "first-detection#logsource",
  "sigma#selections-and-modifiers": "first-detection#selections-and-modifiers",
  "sigma#condition": "first-detection#condition",
  "sigma#sigma-and-native-queries": "platforms#sigma-and-native-queries",
  "sigma#one-rule": "platforms#one-rule",
  "sigma#exclusions": "platforms#exclusions",
  "sigma#a-threshold": "platforms#a-threshold",
  "sigma#query-size-per-step": "platforms#upkeep-compared",
  "sigma#native-queries-for-hunting": "platforms#native-queries-for-hunting",
  "log-collection": "coverage/telemetry",
  schemas: "data-quality/field-mapping",
  "data-quality": "data-quality/validation",
  "coverage#rules-against-attck": "coverage/scoping#rules-against-attck",
  "coverage#counting-rules-with-sigma-analyze": "coverage/scoping#counting-rules-with-sigma-analyze",
  "coverage#from-rule-to-alert": "coverage/effectiveness#evidence-states",
  "coverage#proven-hoped-and-missing": "coverage/effectiveness#proven-hoped-and-missing",
  "coverage#reporting-to-leadership": "coverage/effectiveness#reporting-to-leadership",
  "log-collection#choosing-sources-by-technique": "coverage/scoping#choosing-sources-by-technique",
  "log-collection#defining-an-in-house-log-source": "coverage/scoping#defining-an-in-house-log-source",
  "log-collection#mapping-log-sources-to-data-components": "coverage/scoping#mapping-log-sources-to-data-components",
  "log-collection#techniques-your-logs-can-observe": "coverage/scoping#techniques-your-logs-can-observe",
  "log-collection#components-of-one-analytic": "coverage/scoping#components-of-one-analytic",
  "log-collection#scoping-the-matrix-by-estate": "coverage/scoping#scoping-the-matrix-by-estate",
  writing: "command-line-matching",
  "writing#matching-values": "command-line-matching#matching-values",
  "writing#a-rule-that-matches-nothing": "command-line-matching#a-rule-that-matches-nothing",
  "writing#fixing-the-modifier": "command-line-matching#fixing-the-modifier",
  "writing#a-rule-that-matches-too-much": "command-line-matching#a-rule-that-matches-too-much",
  "writing#fixing-the-condition": "command-line-matching#fixing-the-condition",
  "writing#choosing-the-key": "executable-identity#choosing-the-key",
  "writing#model-written-rules": "testing#model-written-rules",
  "writing#catching-it-before-deployment": "testing#catching-it-before-deployment",
  "writing#grounding-the-model": "testing#grounding-the-model",
  "testing#atomics-on-canary-hosts": "detection-as-code/deployment#atomics-on-canary-hosts",
  "testing#test-folder-per-rule": "testing#running-the-tests",
  "detection-as-code/deployment#sigma-cli-on-your-machine": "detection-as-code/testing#sigma-cli-on-your-machine",
  "detection-as-code/deployment#repository": "detection-as-code/testing#repository",
  "detection-as-code/deployment#workflow": "detection-as-code/testing#workflow",
  "detection-as-code/deployment#attack-check": "detection-as-code/testing#attack-check",
  "detection-as-code/deployment#attck-tags": "detection-as-code/testing#attck-tags",
  "detection-as-code/deployment#events-to-test-with": "detection-as-code/testing#events-to-test-with",
  "writing#testing-bits-in-a-mask": "field-availability#testing-bits-in-a-mask",
  "writing#brokered-lsass-handles": "field-availability#brokered-lsass-handles",
};
