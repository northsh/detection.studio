/**
 * Docs navigation that feels instant.
 *
 * - Prefetch on intent: hovering a docs link for 65 ms, focusing it or touching it
 *   calls the matched route's lazy loader, so the page chunk is cached before the click.
 * - Plain `<a href="/docs/...">` links in rendered markdown go through the router
 *   instead of reloading the whole app.
 * - `prefetchWhenIdle` loads the next page's chunk once the browser is idle.
 *
 * Each loader runs at most once, and nothing is prefetched when the reader has
 * Save-Data on or a 2G connection.
 */
import { onBeforeUnmount, onMounted } from "vue";
import type { Router } from "vue-router";

export const HOVER_DELAY_MS = 65;

type Loader = () => Promise<unknown>;

/** Lazy route components are plain functions; loaded components are objects. */
const isLoader = (c: unknown): c is Loader => typeof c === "function";

/**
 * Turns an absolute link URL into a router path under the docs, or `undefined`
 * when the link leaves the docs, the origin or the app's base path.
 */
export function docsRoutePath(href: string, base: string, origin: string): string | undefined {
  let url: URL;
  try {
    url = new URL(href, origin);
  } catch {
    return undefined;
  }
  if (url.origin !== origin) return undefined;
  const prefix = base.endsWith("/") ? base.slice(0, -1) : base;
  if (prefix && !url.pathname.startsWith(`${prefix}/`)) return undefined;
  const path = url.pathname.slice(prefix.length) || "/";
  if (path !== "/docs" && !path.startsWith("/docs/")) return undefined;
  return path + url.search + url.hash;
}

/** True when the reader asked for less data (Save-Data, or a 2G connection). */
export function prefersLessData(nav: unknown = typeof navigator === "undefined" ? undefined : navigator): boolean {
  const conn = (nav as { connection?: { saveData?: boolean; effectiveType?: string } } | undefined)?.connection;
  return !!conn?.saveData || /(^|-)2g$/.test(conn?.effectiveType ?? "");
}

export interface Prefetcher {
  /** Loads the chunks of the route at `path` (a router path, no base). */
  prefetch(path: string): void;
}

export function createPrefetcher(
  resolve: (path: string) => { matched: { components?: Record<string, unknown> | null }[] },
  lessData: () => boolean = prefersLessData,
): Prefetcher {
  const done = new WeakSet<Loader>();
  return {
    prefetch(path) {
      if (lessData()) return;
      let matched;
      try {
        matched = resolve(path).matched;
      } catch {
        return;
      }
      for (const record of matched) {
        for (const component of Object.values(record.components ?? {})) {
          if (!isLoader(component) || done.has(component)) continue;
          done.add(component);
          // A failed prefetch is retried by the real navigation, which reports it
          component().catch(() => done.delete(component));
        }
      }
    },
  };
}

const prefetchers = new WeakMap<Router, Prefetcher>();
function prefetcherFor(router: Router): Prefetcher {
  let p = prefetchers.get(router);
  if (!p) prefetchers.set(router, (p = createPrefetcher((path) => router.resolve(path))));
  return p;
}

/** Prefetches the route at `path` when the browser is next idle. */
export function prefetchWhenIdle(router: Router, path: string) {
  if (typeof window === "undefined") return;
  const run = () => prefetcherFor(router).prefetch(path);
  if ("requestIdleCallback" in window) window.requestIdleCallback(run, { timeout: 3000 });
  else setTimeout(run, 1500);
}

/** Prefetches the route at `path` now (search results call this as the selection moves). */
export function prefetchRoute(router: Router, path: string) {
  if (typeof window === "undefined") return;
  prefetcherFor(router).prefetch(path);
}

/**
 * Listens on the document, so links in the nav, the page, prev / next and
 * teleported dialogs are all covered while the docs shell is mounted.
 */
export function useDocsPrefetch(router: Router) {
  const base = import.meta.env.BASE_URL ?? "/";
  let hoverTimer: ReturnType<typeof setTimeout> | undefined;
  let hovered: Element | null = null;

  const linkPath = (target: EventTarget | null) => {
    const a = (target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
    if (!a || a.target === "_blank" || a.hasAttribute("download")) return undefined;
    const path = docsRoutePath(a.href, base, location.origin);
    return path ? { a, path } : undefined;
  };
  const prefetch = (path: string) => prefetcherFor(router).prefetch(path);

  function onOver(e: PointerEvent) {
    const link = linkPath(e.target);
    if (!link || link.a === hovered) return;
    hovered = link.a;
    clearTimeout(hoverTimer);
    hoverTimer = setTimeout(() => prefetch(link.path), HOVER_DELAY_MS);
  }
  function onOut(e: PointerEvent) {
    if (hovered && !hovered.contains(e.relatedTarget as Node | null)) {
      hovered = null;
      clearTimeout(hoverTimer);
    }
  }
  function onIntent(e: Event) {
    const link = linkPath(e.target);
    if (link) prefetch(link.path);
  }
  // Markdown links are plain anchors: route them in-app instead of a full reload.
  // router-link has already called preventDefault on its own clicks.
  function onClick(e: MouseEvent) {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const link = linkPath(e.target);
    // A heading on the same page: leave it to the browser's anchor jump
    if (!link || router.resolve(link.path).path === router.currentRoute.value.path) return;
    e.preventDefault();
    router.push(link.path);
  }

  onMounted(() => {
    document.addEventListener("pointerover", onOver, { passive: true });
    document.addEventListener("pointerout", onOut, { passive: true });
    document.addEventListener("focusin", onIntent);
    document.addEventListener("touchstart", onIntent, { passive: true });
    document.addEventListener("click", onClick);
  });
  onBeforeUnmount(() => {
    clearTimeout(hoverTimer);
    document.removeEventListener("pointerover", onOver);
    document.removeEventListener("pointerout", onOut);
    document.removeEventListener("focusin", onIntent);
    document.removeEventListener("touchstart", onIntent);
    document.removeEventListener("click", onClick);
  });
}
