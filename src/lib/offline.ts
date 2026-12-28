/**
 * The Studio without a connection, from the page's side. The service worker
 * (src/offline) stores the Studio itself. What Python needs is stored from
 * here, as each target is used, because the first visit downloads it before
 * there is a service worker to see it.
 */
import { computed, reactive, ref } from "vue";
import { DEFAULT_PYSIGMA_STACKS, DEFAULT_STACK } from "@northsh/pysigma-node/targets";
import type { SigmaConverter } from "@northsh/pysigma-node";
import { INDEX_ACCEPT, pythonCache, pythonFile, shellPrefix } from "@/offline/names";
import { SIGMA_TARGETS } from "@/types/SIEMs";

const BASE = import.meta.env.BASE_URL;
const TARGETS_KEY = "offline-targets";
const OFF_KEY = "offline-off";

const read = (key: string) => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};

/** Browsers without service workers, private windows and the dev server have no offline support */
export const offlineSupported = () => import.meta.env.PROD && typeof navigator !== "undefined" && !!navigator.serviceWorker && typeof caches !== "undefined";

/** Kept unless the reader turned it off in Settings */
export const offlineOn = ref(typeof localStorage === "undefined" || !read(OFF_KEY));
/** Whether the Studio's own files are stored */
export const studioStored = ref(false);

/** What a target needs, so a stored one counts as missing once its versions change */
export function targetVersion(id: string): string {
  const target = SIGMA_TARGETS.get(id);
  return `${target?.requirement ?? target?.backend}, pysigma ${DEFAULT_PYSIGMA_STACKS[target?.stack ?? DEFAULT_STACK]?.pysigma}, pyodide ${__PYODIDE_VERSION__}`;
}
const stored = ref<Record<string, string>>({});
try {
  stored.value = JSON.parse(read(TARGETS_KEY) ?? "{}");
} catch {
  // Written by hand, or cut off: the targets are stored again as they are used
}
/** Targets that convert without a connection */
export const storedTargets = computed(() => [...SIGMA_TARGETS.keys()].filter((id) => stored.value[id] === targetVersion(id)));

function rememberTargets(ids: string[]) {
  const next = { ...stored.value };
  for (const id of ids) next[id] = targetVersion(id);
  stored.value = next;
  localStorage.setItem(TARGETS_KEY, JSON.stringify(next));
}

const kept = new Set<string>();
/**
 * Stores Python's files under the URLs they came from. The browser has just
 * downloaded them, so most come out of its own cache. Throws when one cannot
 * be stored, since a target with a file missing does not convert.
 */
export async function keepPython(urls: string[], cache: Pick<Cache, "match" | "put" | "keys" | "delete">, load: typeof fetch = fetch) {
  const todo = [...new Set(urls)].filter((url) => pythonFile(url) && !kept.has(url));
  // An index last, so a stored one never names a wheel that is missing
  todo.sort((a, b) => Number(pythonFile(a) === "index") - Number(pythonFile(b) === "index"));
  for (const url of todo) {
    const index = pythonFile(url) === "index";
    if (index || !(await cache.match(url, { ignoreVary: true }))) {
      const response = await load(url, { cache: "force-cache", ...(index && { headers: { Accept: INDEX_ACCEPT } }) });
      if (response.status !== 200) throw new Error(`${url} did not load (${response.status})`);
      await cache.put(url, response);
    }
    kept.add(url);
  }
  // One Pyodide release is 6 MB, and the last one is of no use
  const release = (url: string) => /\/pyodide\/v[^/]+\//.exec(url)?.[0];
  const current = urls.map(release).find(Boolean);
  if (!current) return;
  for (const { url } of await cache.keys()) if (release(url) && release(url) !== current) await cache.delete(url);
}

/** Stores what this converter has downloaded, and the targets it can convert to */
async function keep(converter: SigmaConverter) {
  const { installedBackends } = converter.getStatus();
  await keepPython(await converter.resourceUrls(), await caches.open(pythonCache(BASE)));
  rememberTargets(installedBackends);
}

export async function checkStudioStored() {
  studioStored.value =
    offlineSupported() && !!(await navigator.serviceWorker.getRegistration(BASE))?.active && (await caches.keys()).some((n) => n.startsWith(shellPrefix(BASE)));
}

/** Called while the converter is idle: makes the Studio and the targets in use work offline */
export async function syncOffline(converter: SigmaConverter | null) {
  if (!offlineOn.value || !offlineSupported()) return;
  try {
    await navigator.serviceWorker.register(`${BASE}sw.js`, { scope: BASE });
    if (converter && navigator.onLine) await keep(converter);
  } catch (e) {
    // No room, a blocked request, or a browser that refuses: the Studio works as before
    console.warn("Not stored for offline use:", e);
  }
}

// ── Settings ────────────────────────────────────────────────────

export const downloads = reactive({ running: false, done: 0, total: 0, now: "", failed: [] as string[] });
let stop = false;
export const stopDownloads = () => (stop = true);

/** Installs every target that is not stored yet in a converter of its own, and stores what that downloads */
export async function downloadTargets() {
  if (downloads.running) return;
  const has = new Set(storedTargets.value);
  // Targets on one pySigma version together, because switching reinstalls it
  const stackOf = (id: string) => SIGMA_TARGETS.get(id)?.stack ?? DEFAULT_STACK;
  const ids = [...SIGMA_TARGETS.keys()].filter((id) => !has.has(id)).sort((a, b) => stackOf(a).localeCompare(stackOf(b)));
  Object.assign(downloads, { running: true, done: 0, total: ids.length, now: "", failed: [] });
  stop = false;
  // Asks the browser not to clear the site's storage when the disk fills up
  void navigator.storage?.persist?.().catch(() => false);
  const { newConverter } = await import("@/lib/sigmaEngine");
  const converter = newConverter();
  try {
    await installed(await navigator.serviceWorker.register(`${BASE}sw.js`, { scope: BASE }));
    for (const id of ids) {
      if (stop) break;
      downloads.now = SIGMA_TARGETS.get(id)!.title ?? id;
      const { success, error } = await converter.installBackend(id);
      try {
        if (!success) throw new Error(error);
        await keep(converter);
      } catch (e) {
        console.warn(`${id} was not stored:`, e);
        downloads.failed.push(downloads.now);
      }
      downloads.done++;
    }
  } finally {
    converter.dispose();
    downloads.running = false;
    await checkStudioStored();
  }
}

/** Waits until a new worker has stored the Studio, or has failed to */
function installed({ installing }: ServiceWorkerRegistration): Promise<void> {
  return new Promise((done) => {
    if (!installing) return done();
    installing.addEventListener("statechange", () => {
      if (installing.state === "activated" || installing.state === "redundant") done();
    });
  });
}

/** Turns offline support on or off. Off deletes what is stored. */
export async function setOffline(on: boolean) {
  offlineOn.value = on;
  if (on) {
    localStorage.removeItem(OFF_KEY);
    await installed(await navigator.serviceWorker.register(`${BASE}sw.js`, { scope: BASE }));
  } else {
    localStorage.setItem(OFF_KEY, "1");
    localStorage.removeItem(TARGETS_KEY);
    stored.value = {};
    kept.clear();
    stop = true;
    await (await navigator.serviceWorker.getRegistration(BASE))?.unregister();
    for (const name of await caches.keys()) if (name.startsWith(shellPrefix(BASE)) || name === pythonCache(BASE)) await caches.delete(name);
  }
  await checkStudioStored();
}

/**
 * What to say when a conversion failed because its target could not be
 * downloaded, or nothing when that is not why. A computer on a network
 * without internet counts as online, so the error is looked at too.
 */
export function offlineProblem(target: string, installed: string[], error: string): string | undefined {
  if (installed.includes(target)) return;
  const download = /Can't fetch metadata|Failed to fetch|Load failed|NetworkError|dynamically imported module|Importing a module script/i.test(error);
  if (!download && globalThis.navigator?.onLine !== false) return;
  return `${SIGMA_TARGETS.get(target)?.title ?? target} is not on this computer yet and did not download. Check the connection.`;
}
