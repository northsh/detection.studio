#!/usr/bin/env node
/**
 * Keeps the pull zone's edge rules in step with the site. Each rule is matched
 * by its description, so a run updates the rule it made before instead of adding a copy.
 *
 * - The handbook's Markdown copies (/docs.md and /docs/<path>.md, "View as Markdown") are
 *   served as text/plain, which every browser shows inline. Storage serves
 *   .md files with a type browsers download, and Firefox downloads text/markdown too.
 *
 * Usage: node scripts/bunny-edge-rules.mjs [--dry-run]
 * Environment: STORAGE_KEY (the account API key) and ZONE_ID.
 * Edge rule fields and enums follow BunnyWay/terraform-provider-bunnynet.
 */
import { pathToFileURL } from "node:url";

const API = "https://api.bunny.net";
/** ActionType and trigger enums from the Bunny API */
const SET_RESPONSE_HEADER = 5;
const TRIGGER_URL = 0;
const MATCH_ANY = 0;

export const RULES = [
  {
    Description: "detection.studio: show Markdown pages in the browser",
    Enabled: true,
    ActionType: SET_RESPONSE_HEADER,
    ActionParameter1: "Content-Type",
    ActionParameter2: "text/plain; charset=utf-8",
    ActionParameter3: "",
    ExtraActions: [],
    TriggerMatchingType: MATCH_ANY,
    Triggers: [{ Type: TRIGGER_URL, PatternMatchingType: MATCH_ANY, PatternMatches: ["*/docs.md", "*/docs/*.md"] }],
  },
];

/** The request bodies to send: each wanted rule, with the Guid of the zone's rule of the same description when there is one. */
export function planRules(existing, wanted = RULES) {
  return wanted.map((rule) => {
    const current = existing.find((r) => r.Description === rule.Description);
    return current?.Guid ? { ...rule, Guid: current.Guid } : rule;
  });
}

async function api(path, init = {}) {
  const res = await fetch(API + path, {
    ...init,
    headers: { AccessKey: process.env.STORAGE_KEY, Accept: "application/json", "Content-Type": "application/json", ...init.headers },
  });
  if (!res.ok) throw new Error(`${init.method ?? "GET"} ${path}: ${res.status} ${await res.text()}`);
  const text = await res.text();
  return text ? JSON.parse(text) : undefined;
}

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const zone = process.env.ZONE_ID;
  if (!process.env.STORAGE_KEY || !zone) throw new Error("STORAGE_KEY and ZONE_ID are required");
  const pullzone = await api(`/pullzone/${zone}`);
  for (const body of planRules(pullzone.EdgeRules ?? [])) {
    const verb = body.Guid ? "Updating" : "Adding";
    console.log(`${verb} edge rule "${body.Description}"${dryRun ? " (dry run)" : ""}`);
    if (!dryRun) await api(`/pullzone/${zone}/edgerules/addOrUpdate`, { method: "POST", body: JSON.stringify(body) });
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
