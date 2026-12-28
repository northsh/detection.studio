import { describe, it, expect, vi } from "bun:test";
import { installStaleChunkReload, isChunkLoadError, isReloadingForStaleChunk, reloadForStaleChunk, RELOAD_COOLDOWN_MS } from "@/lib/staleChunkReload";

function memoryStorage() {
  const data = new Map<string, string>();
  return {
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => void data.set(k, v),
  };
}

describe("isChunkLoadError", () => {
  it.each([
    // Messages from DETECTION-STUDIO-4T and -4R (Chrome / Safari).
    "Failed to fetch dynamically imported module: https://detection.studio/assets/RulesBrowser-Dv7x72Nn.js",
    "Importing a module script failed.",
    "error loading dynamically imported module", // Firefox
    "Unable to preload CSS for /assets/index-abc.css",
  ])("recognises %j", (message) => {
    expect(isChunkLoadError(new TypeError(message))).toBe(true);
  });

  it.each([new Error("Cannot read properties of undefined"), undefined, null, "nope"])("ignores unrelated errors (%j)", (error) => {
    expect(isChunkLoadError(error)).toBe(false);
  });
});

describe("reloadForStaleChunk", () => {
  it("reloads, then refuses again within the cooldown, then allows after it", () => {
    let now = 1_000_000;
    const reload = vi.fn();
    const env = { storage: memoryStorage(), now: () => now, reload };

    expect(reloadForStaleChunk(env, "/browser?ruleId=x")).toBe(true);
    expect(reload).toHaveBeenLastCalledWith("/browser?ruleId=x");

    now += RELOAD_COOLDOWN_MS - 1;
    expect(reloadForStaleChunk(env)).toBe(false);
    expect(reload).toHaveBeenCalledTimes(1);

    now += 1;
    expect(reloadForStaleChunk(env)).toBe(true);
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it("still reloads when sessionStorage throws", () => {
    const reload = vi.fn();
    const storage = {
      getItem: () => {
        throw new Error("SecurityError");
      },
      setItem: () => {
        throw new Error("SecurityError");
      },
    };
    expect(reloadForStaleChunk({ storage, now: () => 1, reload })).toBe(true);
    expect(reload).toHaveBeenCalledOnce();
  });
});

describe("installStaleChunkReload", () => {
  function setup() {
    const target = new EventTarget();
    vi.stubGlobal("window", target);
    let before: (to: { fullPath: string }) => void = () => {};
    let after: () => void = () => {};
    const router = {
      beforeEach: (guard: typeof before) => void (before = guard),
      afterEach: (hook: typeof after) => void (after = hook),
      onError: () => {},
      resolve: (path: string) => ({ href: `/base${path}` }),
    };
    const reload = vi.fn();
    installStaleChunkReload(router, { storage: memoryStorage(), now: () => 1_000_000, reload });
    const fail = () => {
      const event = new Event("vite:preloadError", { cancelable: true });
      target.dispatchEvent(event);
      return event;
    };
    return { go: (fullPath: string) => before({ fullPath }), arrive: () => after(), reload, fail };
  }

  it("does not reload the open page while there is no connection", () => {
    try {
      const { go, reload, fail } = setup();
      vi.stubGlobal("navigator", { onLine: false });
      expect(fail().defaultPrevented).toBe(false);
      expect(reload).not.toHaveBeenCalled();
      // The page that was asked for is the service worker's to answer
      go("/settings");
      fail();
      expect(reload).toHaveBeenCalledWith("/base/settings");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("reloads into the page that was asked for", () => {
    try {
      const { go, reload, fail } = setup();
      go("/docs/deeper/dcsync#fix");
      expect(fail().defaultPrevented).toBe(true);
      expect(reload).toHaveBeenCalledWith("/base/docs/deeper/dcsync#fix");
      expect(isReloadingForStaleChunk()).toBe(true);
      // Within the cooldown the error goes through instead of looping
      expect(fail().defaultPrevented).toBe(false);
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("reloads the current page when a part of it fails after the navigation", () => {
    try {
      const { go, arrive, reload, fail } = setup();
      go("/browser");
      arrive();
      fail();
      expect(reload).toHaveBeenCalledWith(undefined);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
