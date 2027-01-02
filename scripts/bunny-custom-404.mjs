#!/usr/bin/env node
/**
 * Points the storage zone's 404 responses at the custom 404 page from this
 * build. Bunny serves that file with the 404 status, and the SPA router
 * renders the page for the address in the browser.
 *
 * Usage: node scripts/bunny-custom-404.mjs [--dry-run]
 * Environment: STORAGE_KEY and STORAGE_NAME.
 */
import { pathToFileURL } from "node:url";

const API = "https://api.bunny.net";
export const CUSTOM_404_PATH = "/404.html";

/** The fields to send for a storage zone, leaving the 404 status as a 404. */
export function custom404Body() {
  return { Custom404FilePath: CUSTOM_404_PATH, Rewrite404To200: false };
}

export function storageZoneNamed(zones, name) {
  return zones.find((zone) => zone.Name === name);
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
  const { STORAGE_KEY, STORAGE_NAME } = process.env;
  if (!STORAGE_KEY || !STORAGE_NAME) throw new Error("STORAGE_KEY and STORAGE_NAME are required");
  const zone = storageZoneNamed(await api("/storagezone"), STORAGE_NAME);
  if (!zone) throw new Error(`No storage zone named ${STORAGE_NAME}`);
  if (zone.Custom404FilePath === CUSTOM_404_PATH && zone.Rewrite404To200 === false) {
    console.log(`Custom 404 page is already ${CUSTOM_404_PATH} on ${STORAGE_NAME}`);
    return;
  }
  console.log(`Setting the custom 404 page to ${CUSTOM_404_PATH} on ${STORAGE_NAME}${dryRun ? " (dry run)" : ""}`);
  if (!dryRun) await api(`/storagezone/${zone.Id}`, { method: "POST", body: JSON.stringify(custom404Body()) });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
