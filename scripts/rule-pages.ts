/**
 * Writes a page and a preview image per rule to rules/ on the site, for the
 * links the rule browser's Share button gives (src/lib/rulePages.ts).
 *
 *   bun scripts/rule-pages.ts                      after a deploy: uploads to Bunny what changed
 *   bun scripts/rule-pages.ts --out <dir> [id ...]  writes them to a folder instead
 *
 * rules/manifest.json, stored beside the pages, has a hash of each one. A rule
 * whose hash is the same is neither rendered nor uploaded, so most deploys
 * write a few rules. A change of the design writes all of them, which takes
 * some minutes. Pages of rules that are gone stay up, for the links to them.
 *
 * Needs .sigma-repo and .rule-sources, which scripts/generate-sigma-index.ts
 * gets. Environment for Bunny: as in scripts/bunny-prune.mjs.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { blockLines, BROWSER_ACCENT, design, loadFonts, type OgCard, renderOgImage } from "../src/lib/plugins/docsOgPlugin.ts";
import { hasRulePage, RULE_PAGES_DIR, rulePageHtml } from "../src/lib/rulePages.ts";
import { publisher, RULE_SOURCES } from "../src/lib/ruleSources.ts";
import { productName, sourceName } from "../src/lib/ruleTree.ts";
import type { SigmaRule } from "../src/stores/SigmaBrowserStore.ts";
// @ts-expect-error a plain Node script, which the deploy also runs without a build
import { request } from "./bunny-prune.mjs";

export interface RulePage {
  id: string;
  card: OgCard;
  html: string;
  hash: string;
}

/** Colour is for severity, as in the rule list. The rest have the browser's own */
const ACCENTS: Record<string, string> = { critical: "#f87171", high: "#fb923c" };

export function ruleCard(rule: SigmaRule, text: string): OgCard {
  const attack = rule.tags.flatMap((t) => /^attack\.(t\d{4}(?:\.\d{3})?)$/i.exec(t)?.[1].toUpperCase() ?? []);
  const lines = blockLines(text, "correlation") ?? blockLines(text, "detection");
  return {
    path: rule.id,
    area: "Rule browser",
    title: rule.title.trim(),
    description: rule.description.replace(/\s+/g, " ").trim(),
    label: rule.level ? `${rule.level} severity` : "Sigma rule",
    accent: ACCENTS[rule.level] ?? BROWSER_ACCENT,
    footer: `${publisher(rule)} · ${productName(rule.logsource?.product)}, ${sourceName(rule)}`,
    ...(attack.length ? { attack } : {}),
    // Files indented by four lose their values off the edge of the card
    ...(lines ? { rule: lines[1]?.startsWith("    ") ? lines.map((l) => l.replace(/^ +/, (s) => " ".repeat(Math.ceil(s.length / 2)))) : lines } : {}),
  };
}

function ruleFile(rule: SigmaRule): string {
  if (rule.source === "labs") return join("public", rule.path);
  const source = RULE_SOURCES.find((s) => s.id === rule.source);
  return source ? join(".rule-sources", `${source.id}-${source.ref.slice(0, 12)}`, rule.path.slice(source.id.length + 1)) : join(".sigma-repo", rule.path);
}

function collect(): RulePage[] {
  const rules: SigmaRule[] = JSON.parse(readFileSync("public/sigma-rules-index.json", "utf8"));
  return rules.filter(hasRulePage).map((rule) => {
    const card = ruleCard(rule, readFileSync(ruleFile(rule), "utf8"));
    const html = rulePageHtml(rule, publisher(rule));
    return { id: rule.id, card, html, hash: createHash("sha256").update(design()).update(JSON.stringify(card)).update(html).digest("hex").slice(0, 16) };
  });
}

const { STORAGE_NAME, STORAGE_PASSWORD, STORAGE_KEY, ZONE_ID, STORAGE_ENDPOINT = "storage.bunnycdn.com" } = process.env;
const store = `${STORAGE_ENDPOINT.includes("://") ? "" : "https://"}${STORAGE_ENDPOINT}/${STORAGE_NAME}/${RULE_PAGES_DIR}`;
const headers = { AccessKey: STORAGE_PASSWORD ?? "" };

async function put(out: string | undefined, name: string, body: string | Buffer) {
  if (out) return writeFileSync(join(out, name), body);
  const response = await request(`${store}/${name}`, { method: "PUT", headers: { ...headers, "Content-Type": "application/octet-stream" }, body });
  if (!response.ok) throw new Error(`Uploading ${name} failed with status ${response.status}`);
}

/** Renders one part of the pages. The image goes first: a page must not point at one that is not there */
async function work() {
  const { pages, out } = workerData as { pages: RulePage[]; out?: string };
  const fonts = loadFonts();
  // Uploads run beside the rendering, some at a time
  const running = new Set<Promise<void>>();
  let failure: unknown;
  for (const page of pages) {
    const png = await renderOgImage(page.card, fonts);
    const upload = (async () => {
      await put(out, `${page.id}.png`, png);
      await put(out, `${page.id}.html`, page.html);
      parentPort!.postMessage(page.id);
    })()
      .catch((error) => void (failure = error))
      .finally(() => running.delete(upload));
    running.add(upload);
    if (running.size >= 8) await Promise.race(running);
    if (failure) break;
  }
  await Promise.all(running);
  if (failure) throw failure;
}

async function readManifest(): Promise<Record<string, string>> {
  const response = await request(`${store}/manifest.json`, { headers });
  if (response.status === 404) return {};
  if (!response.ok) throw new Error(`Reading the manifest failed with status ${response.status}`);
  return response.json();
}

async function purge(ids: string[]) {
  if (!ids.length || !STORAGE_KEY || !ZONE_ID) return;
  const response = await request(`https://api.bunny.net/pullzone/${ZONE_ID}/purgeCache`, { method: "POST", headers: { AccessKey: STORAGE_KEY } });
  if (!response.ok) throw new Error(`Purging the pull zone failed with status ${response.status}`);
}

async function main() {
  const args = process.argv.slice(2);
  const out = args[0] === "--out" ? args[1] : undefined;
  const only = out ? args.slice(2) : [];
  if (out) mkdirSync(out, { recursive: true });
  else if (!STORAGE_NAME || !STORAGE_PASSWORD) throw new Error("STORAGE_NAME and STORAGE_PASSWORD are not set");

  const started = performance.now();
  const all = collect();
  const manifest = out ? {} : await readManifest();
  const pages = all.filter((page) => manifest[page.id] !== page.hash && (!only.length || only.includes(page.id)));
  const changed = pages.filter((page) => manifest[page.id]).map((page) => page.id);
  console.log(`${all.length} rules, ${pages.length} to write`);

  const hashes = new Map(pages.map((page) => [page.id, page.hash]));
  let done = 0;
  // Saved as it goes, so that a run that is cut off is not started over
  const save = () => (out ? undefined : put(out, "manifest.json", JSON.stringify(manifest)));
  let saving: Promise<unknown> = Promise.resolve();
  const count = Math.min(availableParallelism(), Math.ceil(pages.length / 8));
  const results = await Promise.allSettled(
    Array.from(
      { length: count },
      (_, i) =>
        new Promise<void>((resolve, reject) => {
          const worker = new Worker(new URL(import.meta.url), { workerData: { pages: pages.filter((_, n) => n % count === i), out } });
          worker.on("message", (id: string) => {
            manifest[id] = hashes.get(id)!;
            if (++done % 500 === 0) {
              console.log(`${done} written`);
              saving = saving.then(save).catch(() => undefined);
            }
          });
          worker.on("error", reject);
          worker.on("exit", (code) => (code ? reject(new Error(`A worker stopped with code ${code}`)) : resolve()));
        }),
    ),
  );
  await saving;
  if (done) await save();
  // New pages were never cached
  if (!out) await purge(changed);
  console.log(`${done} written in ${Math.round((performance.now() - started) / 1000)} s`);
  const failed = results.find((r) => r.status === "rejected");
  if (failed) throw (failed as PromiseRejectedResult).reason;
}

if (!isMainThread) await work();
else if (import.meta.main)
  await main().catch((error) => {
    console.error(`::error::${error instanceof Error ? error.message : error}`);
    process.exit(1);
  });
