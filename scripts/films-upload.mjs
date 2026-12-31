#!/usr/bin/env node
/**
 * Stores new Labs films and their posters in films/ of their own Bunny
 * storage zone, served at films.north.sh, or with --logs the whole logs of tests in logs/. It deletes nothing, and stops before the first upload if a
 * stored file of the same name holds something else.
 *
 * Usage: FILMS_PASSWORD=... node scripts/films-upload.mjs <folder with films> <storage zone> [--logs | --only <film>]
 *
 * FILMS_PASSWORD is the zone's own password. Run by hand, after
 * `python -m collection.film_store pack` or `python -m collection.public.logs`
 * in the private Labs repository.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { localFiles, request } from "./bunny-prune.mjs";

// A test and the start of the film's hash, or a run at a desktop and the same
const NAME = /^((?:T\d{4}(?:\.\d{3})?-\d+|[a-z]+(?:-[a-z]+)*-[0-9a-f]{8})-[0-9a-f]{8})(\.mp4|(-small)?\.webp)$/;
export const LOG = /^(T\d{4}(?:\.\d{3})?-\d+-[a-z0-9.-]+-[0-9a-f]{8})\.jsonl\.gz$/;

/** Sorts the folder's films by what the store has. Both sides map a file name to its SHA-256. */
export function planFilms(stored, local, only, names = NAME) {
  const films = [...local].filter(([name]) => (only ? names.exec(name)?.[1] === only : names.test(name)));
  return {
    upload: films.filter(([name]) => !stored.has(name)).map(([name]) => name),
    differ: films.filter(([name, hash]) => stored.has(name) && stored.get(name)?.toLowerCase() !== hash).map(([name]) => name),
  };
}

async function main() {
  const [folder, zone, flag, only] = process.argv.slice(2);
  if (!folder || !/^[\w-]+$/.test(zone ?? "") || (flag && flag !== "--logs" && (flag !== "--only" || !only)))
    throw new Error("Pass the folder with the films and the storage zone");
  const [part, names] = flag === "--logs" ? ["logs", LOG] : ["films", NAME];
  const password = process.env.FILMS_PASSWORD;
  if (!password) throw new Error("Set FILMS_PASSWORD to the storage zone's password");
  const access = { AccessKey: password };
  const base = `https://storage.bunnycdn.com/${zone}/${part}/`;
  const list = async () => {
    const response = await request(base, { headers: { ...access, Accept: "application/json" } });
    if (response.status === 404) return new Map();
    if (!response.ok) throw new Error(`Listing ${part}/ failed with status ${response.status}`);
    return new Map((await response.json()).map((file) => [file.ObjectName, file.Checksum]));
  };
  const hash = (name) =>
    createHash("sha256")
      .update(readFileSync(join(folder, name)))
      .digest("hex");
  const local = new Map(localFiles(folder).map((name) => [name, hash(name)]));

  const { upload, differ } = planFilms(await list(), local, only, names);
  if (differ.length) throw new Error(`${differ.length} stored files hold something else, such as ${differ[0]}`);
  for (let i = 0; i < upload.length; i += 10)
    await Promise.all(
      upload.slice(i, i + 10).map(async (name) => {
        const headers = { ...access, Checksum: local.get(name).toUpperCase(), "Content-Type": "application/octet-stream" };
        const response = await request(base + name, { method: "PUT", headers, body: readFileSync(join(folder, name)) });
        if (!response.ok) throw new Error(`${name}: status ${response.status}`);
      }),
    );
  const after = planFilms(await list(), local, only, names);
  if (after.upload.length || after.differ.length) throw new Error(`${after.upload.length + after.differ.length} files did not arrive whole`);
  console.log(`${upload.length} files uploaded`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
