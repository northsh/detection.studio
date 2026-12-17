/**
 * Recovery for stale code-split chunks.
 *
 * Every deploy replaces the hashed chunk files, so a tab opened before the
 * deploy fails to load lazily-imported routes ("Failed to fetch dynamically
 * imported module", "Importing a module script failed."). Reloading picks up
 * the new index.html and its chunk names.
 *
 * Reloads are rate-limited through sessionStorage so a chunk that is genuinely
 * broken (rather than stale) can't put the tab into a reload loop.
 */

const STORAGE_KEY = "detection-studio:stale-chunk-reload";
export const RELOAD_COOLDOWN_MS = 10_000;

const CHUNK_ERROR_PATTERNS = [
  /Failed to fetch dynamically imported module/i,
  /error loading dynamically imported module/i,
  /Importing a module script failed/i,
  /Unable to preload CSS/i,
];

export function isChunkLoadError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error ?? "");
  return CHUNK_ERROR_PATTERNS.some((pattern) => pattern.test(message));
}

interface ReloadEnv {
  storage: Pick<Storage, "getItem" | "setItem">;
  now: () => number;
  reload: (url?: string) => void;
}

/**
 * Reload (optionally to `url`) unless we already did so within the cooldown.
 * Returns whether a reload was triggered.
 */
export function reloadForStaleChunk(env: ReloadEnv, url?: string): boolean {
  let last = 0;
  try {
    last = Number(env.storage.getItem(STORAGE_KEY)) || 0;
  } catch {
    /* storage unavailable (privacy mode) — still allow one reload */
  }
  const now = env.now();
  if (last && now - last < RELOAD_COOLDOWN_MS) return false;
  try {
    env.storage.setItem(STORAGE_KEY, String(now));
  } catch {
    /* ignore */
  }
  env.reload(url);
  return true;
}

function browserEnv(): ReloadEnv {
  return {
    storage: window.sessionStorage,
    now: () => Date.now(),
    reload: (url) => {
      if (url) window.location.assign(url);
      else window.location.reload();
    },
  };
}

interface RouterLike {
  onError(handler: (error: unknown, to: { fullPath: string }) => void): unknown;
}

/** Wire stale-chunk recovery into Vite's preload errors and the router. */
export function installStaleChunkReload(router: RouterLike): void {
  window.addEventListener("vite:preloadError", (event) => {
    if (reloadForStaleChunk(browserEnv())) event.preventDefault();
  });

  router.onError((error, to) => {
    if (isChunkLoadError(error)) reloadForStaleChunk(browserEnv(), to?.fullPath);
  });
}
