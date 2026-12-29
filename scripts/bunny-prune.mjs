#!/usr/bin/env node
/**
 * Removes what a deploy left behind in the Bunny storage zone, and purges
 * the pull zone again when it deleted something. The deploy uploads over the old site without deleting it
 * first, so the chunks a cached page or an open tab still asks for stay up.
 *
 * A stored file the new build does not hold is stale:
 *   - under a kept folder (hashed chunks, the lab guest's file system) it is
 *     deleted once it is older than KEEP_DAYS;
 *   - rules/ and films/ are left alone, because other scripts write them;
 *   - anywhere else (a removed page, a renamed image) it is deleted now.
 *
 * Usage: node scripts/bunny-prune.mjs <dist> [--dry-run]
 * Environment: STORAGE_NAME, STORAGE_PASSWORD, and for the purge STORAGE_KEY
 * and ZONE_ID. STORAGE_ENDPOINT defaults to storage.bunnycdn.com.
 */
import { readdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

/** Folders whose old files earlier builds' pages still load. */
export const KEEP_PREFIXES = ["assets/", "lab/vm/rootfs/"];
export const KEEP_DAYS = 14;
/** Not part of the build: scripts/rule-pages.ts writes rules/, and shared links to a rule stay up. scripts/films-upload.mjs keeps films/ */
export const OTHER_PREFIXES = ["rules/", "films/"];

/**
 * Which stored files to delete. `remote` is every file in storage as
 * `{ path, changed }` (path relative to the zone, changed in ms), `local`
 * the paths of the new build.
 */
export function planPrune(remote, local, now, keepDays = KEEP_DAYS, keepPrefixes = KEEP_PREFIXES) {
  const current = new Set(local);
  const cutoff = now - keepDays * 86_400_000;
  const remove = [];
  let kept = 0;
  for (const file of remote) {
    if (current.has(file.path) || OTHER_PREFIXES.some((prefix) => file.path.startsWith(prefix))) continue;
    const held = keepPrefixes.some((prefix) => file.path.startsWith(prefix));
    // A date that does not parse keeps the file: better a stray file than a missing chunk
    if (held && !(file.changed < cutoff)) kept++;
    else remove.push(file.path);
  }
  return { remove, kept };
}

/** Every file under `dir`, as paths with forward slashes relative to it. */
export function localFiles(dir, prefix = "") {
  return readdirSync(join(dir, prefix), { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? localFiles(dir, `${prefix}${entry.name}/`) : [`${prefix}${entry.name}`],
  );
}

/** Bunny writes dates without a zone; they are UTC. */
export const bunnyTime = (text) => Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(text) ? text : `${text}Z`);

export async function request(url, options, attempts = 4) {
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetch(url, options);
      if (response.status < 500 && response.status !== 429) return response;
      if (attempt >= attempts) return response;
    } catch (error) {
      if (attempt >= attempts) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 500 * 2 ** attempt));
  }
}

/** Every file in the storage zone, walking its folders. */
export async function remoteFiles(base, headers, prefix = "") {
  const response = await request(`${base}/${prefix.split("/").map(encodeURIComponent).join("/")}`, { headers: { ...headers, Accept: "application/json" } });
  if (response.status === 404) return [];
  if (!response.ok) throw new Error(`Listing ${prefix || "/"} failed with status ${response.status}`);
  const entries = await response.json();
  const files = [];
  const folders = [];
  for (const entry of entries) {
    if (entry.IsDirectory) folders.push(`${prefix}${entry.ObjectName}/`);
    else files.push({ path: `${prefix}${entry.ObjectName}`, changed: bunnyTime(entry.LastChanged ?? entry.DateCreated ?? "") });
  }
  // A few folders at a time: the lab's file system alone is 1,600 files in one of them
  for (let i = 0; i < folders.length; i += 8) {
    const lists = await Promise.all(folders.slice(i, i + 8).map((folder) => remoteFiles(base, headers, folder)));
    files.push(...lists.flat());
  }
  return files;
}

async function main() {
  const [dist, ...flags] = process.argv.slice(2);
  const dryRun = flags.includes("--dry-run");
  const { STORAGE_NAME, STORAGE_PASSWORD, STORAGE_KEY, ZONE_ID } = process.env;
  const endpoint = process.env.STORAGE_ENDPOINT || "storage.bunnycdn.com";
  if (!dist || !existsSync(join(dist, "index.html"))) throw new Error("Pass the built site's folder: it must hold index.html");
  if (!STORAGE_NAME || !STORAGE_PASSWORD) throw new Error("STORAGE_NAME and STORAGE_PASSWORD are not set");

  const local = localFiles(dist);
  const base = `https://${endpoint}/${STORAGE_NAME}`;
  const headers = { AccessKey: STORAGE_PASSWORD };
  const remote = await remoteFiles(base, headers);
  const { remove, kept } = planPrune(remote, local, Date.now());
  console.log(`${remote.length} files stored, ${local.length} in this build, ${kept} older files kept for ${KEEP_DAYS} days, ${remove.length} to delete`);

  // The upload ran just before this: a build missing from storage means the listing is wrong, so delete nothing
  const present = new Set(remote.map((file) => file.path));
  const missing = local.filter((path) => !present.has(path)).length;
  if (missing > local.length / 10) throw new Error(`${missing} of this build's files are not in storage: not deleting anything`);

  let failed = 0;
  for (let i = 0; i < remove.length; i += 20) {
    await Promise.all(
      remove.slice(i, i + 20).map(async (path) => {
        if (dryRun) return console.log(`would delete ${path}`);
        const response = await request(`${base}/${path.split("/").map(encodeURIComponent).join("/")}`, { method: "DELETE", headers });
        if (!response.ok && response.status !== 404) {
          failed++;
          console.log(`::warning::Deleting ${path} failed with status ${response.status}`);
        }
      }),
    );
  }
  if (remove.length && !dryRun) console.log(`Deleted ${remove.length - failed} files`);

  // The deploy step purged after its upload. A second purge is only for the pages deleted here
  if (dryRun || !remove.length || !STORAGE_KEY || !ZONE_ID) return;
  const purge = await request(`https://api.bunny.net/pullzone/${ZONE_ID}/purgeCache`, { method: "POST", headers: { AccessKey: STORAGE_KEY } });
  if (purge.status !== 204 && !purge.ok) throw new Error(`Purging the pull zone failed with status ${purge.status}`);
  console.log("Pull zone purged");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main().catch((error) => {
    console.error(`::error::${error.message}`);
    process.exit(1);
  });
}
