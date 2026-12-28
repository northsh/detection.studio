/**
 * Sigma rules the docs link to on GitHub: the raw URL to fetch, a peek of the
 * YAML, and a Studio workspace seed for "Open in Studio" (/?rule=<raw url>).
 */
import { placeholderFiles } from "./placeholders.ts";
import type { ExampleSeed } from "@/lib/docsExamples";

const BLOB = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/(.+\.ya?ml)$/i;
const RAW = /^https:\/\/raw\.githubusercontent\.com\/[^/]+\/[^/]+\/.+\.ya?ml$/i;

/** github.com/o/r/blob/branch/path.yml → raw.githubusercontent.com/o/r/branch/path.yml, or null for other links */
export function rawRuleUrl(href: string): string | null {
  if (RAW.test(href)) return href;
  const m = BLOB.exec(href.split(/[?#]/)[0]);
  return m ? `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}` : null;
}

/** The Studio link that opens a rule in a new workspace */
export function studioRuleLink(href: string, base = "/"): string | null {
  const raw = rawRuleUrl(href);
  return raw ? `${base.replace(/\/$/, "")}/?rule=${encodeURIComponent(raw)}` : null;
}

/** The rule's title, read from its top-level `title:` line */
export function ruleTitle(yaml: string): string | undefined {
  const m = /^title:\s*['"]?(.+?)['"]?\s*$/m.exec(yaml);
  return m?.[1];
}

/** Whether fetched text looks like a Sigma rule and not an HTML error page */
export function looksLikeRule(text: string): boolean {
  return /^title:/m.test(text) && /^detection:/m.test(text);
}

const cache = new Map<string, Promise<string>>();

/** Fetches a rule's YAML once per page load */
export function fetchRule(raw: string): Promise<string> {
  if (!RAW.test(raw)) return Promise.reject(new Error("Only raw.githubusercontent.com rule files can be opened."));
  let hit = cache.get(raw);
  if (!hit) {
    hit = fetch(raw).then(async (res) => {
      if (!res.ok) throw new Error(`GitHub returned ${res.status} for this rule.`);
      const text = await res.text();
      if (!looksLikeRule(text)) throw new Error("The file is not a Sigma rule.");
      return text;
    });
    hit.catch(() => cache.delete(raw));
    cache.set(raw, hit);
  }
  return hit;
}

/** A Studio workspace holding one fetched rule */
export function ruleSeed(yaml: string, raw: string): ExampleSeed {
  const file = raw
    .split("/")
    .pop()!
    .replace(/\.ya?ml$/i, "");
  return {
    name: ruleTitle(yaml) ?? file,
    siem: "splunk",
    pipelines: [],
    files: [{ name: file, content: yaml, type: "sigma" }, ...placeholderFiles(yaml)],
    events: null,
    origin: raw,
  };
}
