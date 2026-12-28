/**
 * Compressed share links: "1." and the payload (payload.ts), deflated with
 * dictionary 1 and written as base64url. The number names the dictionary. A
 * dictionary never changes once a link was made with it: a better one gets the
 * next number and stands beside it, and the old one stays for the links that
 * are out there. Links from before this format have no dot (ShareStore.ts).
 *
 * This module and the dictionary load when a link is made or opened.
 */
import { deflateSync, Inflate } from "fflate";
import dictionary1 from "./dictionary1.json";
import { fromPayload, toPayload, type SharedWorkspace } from "./payload";

const DICTIONARIES: Record<string, string> = { "1": dictionary1 as string };
const CURRENT = "1";

/** The most text a link may unpack to, so that a crafted one cannot fill the memory */
export const MAX_UNPACKED = 16 * 1024 * 1024;

export class NewerLinkError extends Error {
  name = "NewerLinkError";
}

const dictionary = (version: string) => new TextEncoder().encode(DICTIONARIES[version]);

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
function fromBase64Url(text: string): Uint8Array {
  return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

/** The hash for a workspace, or null when the format cannot carry it */
export function packLink(workspace: SharedWorkspace): string | null {
  const payload = toPayload(workspace);
  if (payload === null) return null;
  return `${CURRENT}.${toBase64Url(deflateSync(new TextEncoder().encode(payload), { level: 9, mem: 12, dictionary: dictionary(CURRENT) }))}`;
}

/** The workspace in a hash that isPackedLink() accepted. Throws when it is damaged or from a newer version. */
export function unpackLink(hash: string): SharedWorkspace {
  const [version, data] = hash.split(".");
  if (!Object.hasOwn(DICTIONARIES, version)) throw new NewerLinkError();
  const parts: Uint8Array[] = [];
  let size = 0;
  let ended = false;
  const inflate = new Inflate({ dictionary: dictionary(version) }, (chunk, final) => {
    size += chunk.length;
    if (size > MAX_UNPACKED) throw new Error("The link holds too much data");
    parts.push(chunk);
    ended = final;
  });
  const bytes = fromBase64Url(data);
  // In small steps, so the size is checked before much of it is unpacked
  for (let i = 0; i < bytes.length; i += 4096) inflate.push(bytes.subarray(i, i + 4096), i + 4096 >= bytes.length);
  if (!ended) throw new Error("The link is cut short");
  const all = new Uint8Array(size);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return fromPayload(new TextDecoder("utf-8", { fatal: true }).decode(all));
}
