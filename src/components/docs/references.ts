/**
 * The "## References" list at the end of a docs page, parsed at build time
 * (markdown.ts) into the items References.vue renders. Each item is written
 * "- [Publisher: Title](url)". An item without "Publisher: " takes its
 * publisher from the domain.
 */
export type ReferenceKind = "gov" | "docs" | "research" | "rules";

export interface Reference {
  publisher: string;
  title: string;
  url: string;
  domain: string;
  kind: ReferenceKind;
}

export const KIND_LABELS: Record<ReferenceKind, string> = {
  gov: "Government",
  docs: "Vendor docs",
  research: "Research and blogs",
  rules: "Rule repositories",
};

const GOV =
  /(^|\.)(gov|gov\.au|gov\.uk|gc\.ca|govt\.nz|europa\.eu|ncsc\.gov\.uk|nist\.gov|cisa\.gov)$|(^|\.)(cyber\.gov\.au|ncsc\.nl|bsi\.bund\.de|ssi\.gouv\.fr)$/;
const DOCS_HOST = /^(docs|learn|developer|developers|support|knowledge|library|help|manual|registry|api)\./;
const DOCS_DOMAIN = /(^|\.)(readthedocs\.io|attack\.mitre\.org|sigmahq\.io|pypi\.org|splunkbase\.splunk\.com|datatracker\.ietf\.org|sqlite\.org)$/;

export function referenceKind(domain: string): ReferenceKind {
  const d = domain.toLowerCase();
  if (GOV.test(d)) return "gov";
  if (d === "github.com" || d === "gist.github.com") return "rules";
  if (DOCS_HOST.test(d) || DOCS_DOMAIN.test(d)) return "docs";
  return "research";
}

export function referenceDomain(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

/** One reference from its link text and URL */
export function parseReference(text: string, url: string): Reference {
  const domain = referenceDomain(url);
  const m = /^([^:]{1,60}):\s+(.+)$/s.exec(text.trim());
  const publisher = m ? m[1].trim() : domain;
  const title = m ? m[2].trim() : text.trim();
  return { publisher, title, url, domain, kind: referenceKind(domain) };
}

/** One reference from a markdown list line, "- [Publisher: Title](url)" */
export function parseReferenceLine(line: string): Reference | null {
  const m = /^\s*[-*]\s+\[(.+)\]\((\S+?)\)\s*$/.exec(line);
  return m ? parseReference(m[1].replace(/`/g, ""), m[2]) : null;
}
