/**
 * The service worker's decisions, apart from its events (sw.ts), so they can
 * be tested. Two rules keep a returning reader off an old build:
 *
 *   - a page comes from the network, and from the cache only when that fails;
 *   - the Studio is stored as one complete set per build. The page and the
 *     files it asks for always belong together.
 */
import type { OfflineManifest } from "./manifest";
import { pythonCache, pythonFile, shellPrefix } from "./names";

interface Env {
  /** Where the site is served from, "https://detection.studio/" */
  scope: string;
  caches: Pick<CacheStorage, "open" | "keys" | "delete" | "match">;
  fetch: (input: RequestInfo, init?: RequestInit) => Promise<Response>;
  /** How long a page or a package index may take when there is a stored copy */
  patience?: number;
}

const MATCH = { ignoreVary: true };

export function createHandler(manifest: OfflineManifest, { scope, caches, fetch, patience = 4000 }: Env) {
  const base = new URL(scope).pathname;
  const shell = `${shellPrefix(base)}${manifest.rev}`;
  const python = pythonCache(base);
  const files = new Set(manifest.files.map((f) => scope + f));
  const pageUrl = (page: string) => scope + page;

  /** Looks in one cache without creating it, since the reader may have turned offline use off */
  const stored = (cacheName: string, request: RequestInfo) => caches.match(request, { ...MATCH, cacheName });
  /** A copy without the "redirected" mark, which a browser refuses as the answer to a navigation */
  const plain = async (r: Response) => new Response(await r.blob(), { headers: { "content-type": r.headers.get("content-type") ?? "text/html" } });

  /** Stores the whole Studio, or fails and is tried again at the next visit */
  async function install() {
    if (manifest.disabled) return;
    const cache = await caches.open(shell);
    const older = await Promise.all((await caches.keys()).filter((n) => n.startsWith(shellPrefix(base)) && n !== shell).map((n) => caches.open(n)));
    const store = async (url: string) => {
      if (await cache.match(url, MATCH)) return;
      // Hashed names: a file the last build had too is the same file
      for (const old of url.includes("/assets/") ? older : []) {
        const same = await old.match(url, MATCH);
        if (same) return cache.put(url, same);
      }
      const response = await fetch(url);
      if (!response.ok || response.headers.get("content-type")?.startsWith("text/html")) throw new Error(`${url} did not load`);
      await cache.put(url, response);
    };
    const queue = [...files];
    await Promise.all(
      Array.from({ length: 6 }, async () => {
        for (let url = queue.shift(); url; url = queue.shift()) await store(url);
      }),
    );
    for (const page of manifest.pages) {
      const response = await fetch(pageUrl(page) + (page && "/"), { cache: "reload" });
      const text = response.ok ? await response.clone().text() : "";
      // A deploy is not one step: the page can still be the last build's
      if (!text.includes(manifest.entry)) throw new Error(`/${page} is not from this build`);
      await cache.put(pageUrl(page), await plain(response));
    }
  }

  async function activate() {
    for (const name of await caches.keys()) {
      const ours = name.startsWith(shellPrefix(base)) || name === python;
      if (ours && (manifest.disabled || (name !== shell && name !== python))) await caches.delete(name);
    }
  }

  /** The network's answer, or the stored one when it fails, is late or the server has a problem */
  async function networkFirst(network: Promise<Response>, fallback: () => Promise<Response | undefined>): Promise<Response> {
    let timer: Parameters<typeof clearTimeout>[0];
    const late = new Promise<undefined>((done) => (timer = setTimeout(done, patience)));
    const answer = await Promise.race([network.catch(() => undefined), late]);
    clearTimeout(timer);
    if (answer && answer.status < 500) return answer;
    return (await fallback()) ?? network;
  }

  async function page(request: Request, preload?: Promise<Response | undefined>): Promise<Response> {
    const path = new URL(request.url).pathname.slice(base.length).replace(/(?:^|\/)index\.html$|\/$/, "");
    const network = (async () => (await preload) ?? fetch(request))();
    try {
      return await networkFirst(network, async () => (manifest.pages.includes(path) ? stored(shell, pageUrl(path)) : undefined));
    } catch {
      return new Response(offlinePage(base), { status: 503, headers: { "content-type": "text/html; charset=utf-8" } });
    }
  }

  const cacheFirst = async (cacheName: string, request: Request) => (await stored(cacheName, request)) ?? fetch(request);

  /**
   * The response, or nothing when the browser should fetch as if there were no
   * worker. Python's files are only read here: the page stores them
   * (src/lib/offline.ts), once it knows a target has all of its files.
   */
  function respond(request: Request, preload?: Promise<Response | undefined>): Promise<Response> | undefined {
    if (manifest.disabled || request.method !== "GET" || request.headers.has("range")) return;
    if (request.mode === "navigate") return request.url.startsWith(scope) ? page(request, preload) : undefined;
    if (files.has(request.url)) return cacheFirst(shell, request);
    const kind = pythonFile(request.url);
    if (kind === "fixed") return cacheFirst(python, request);
    if (kind === "index") return networkFirst(fetch(request), () => stored(python, request));
  }

  return { install, activate, respond };
}

/** Shown for a page that is not stored, such as a handbook page */
const offlinePage = (base: string) => `<!doctype html>
<html lang="en">
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Offline | detection.studio</title>
<style>
  :root { color-scheme: light dark }
  body { margin: 0; min-height: 100vh; display: grid; place-content: center; gap: 12px; padding: 24px; font: 16px/1.5 system-ui, sans-serif }
  h1 { font-size: 20px; margin: 0 } p { margin: 0; max-width: 44ch }
</style>
<h1>This page needs a connection</h1>
<p>The Studio works offline. The handbook, the rule browser and Labs do not.</p>
<p><a href="${base}">Open the Studio</a></p>
</html>
`;
