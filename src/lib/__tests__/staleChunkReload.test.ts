import { describe, it, expect, vi } from "bun:test";
import {
  isChunkLoadError,
  reloadForStaleChunk,
  RELOAD_COOLDOWN_MS,
} from "@/lib/staleChunkReload";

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

  it.each([new Error("Cannot read properties of undefined"), undefined, null, "nope"])(
    "ignores unrelated errors (%j)",
    (error) => {
      expect(isChunkLoadError(error)).toBe(false);
    },
  );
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
