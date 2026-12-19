import { describe, expect, it, vi } from "bun:test";
import { createPrefetcher, docsRoutePath, prefersLessData } from "@/lib/prefetch";

const ORIGIN = "https://detection.studio";

describe("docsRoutePath", () => {
  it("keeps docs paths with their query and hash", () => {
    expect(docsRoutePath(`${ORIGIN}/docs/splunk?x=1#tuning`, "/", ORIGIN)).toBe("/docs/splunk?x=1#tuning");
    expect(docsRoutePath(`${ORIGIN}/docs`, "/", ORIGIN)).toBe("/docs");
  });

  it("strips a preview base path", () => {
    expect(docsRoutePath(`${ORIGIN}/repo/pr-7/docs/ci`, "/repo/pr-7/", ORIGIN)).toBe("/docs/ci");
    expect(docsRoutePath(`${ORIGIN}/docs/ci`, "/repo/pr-7/", ORIGIN)).toBeUndefined();
  });

  it("ignores other origins and non-docs routes", () => {
    expect(docsRoutePath("https://example.com/docs/ci", "/", ORIGIN)).toBeUndefined();
    expect(docsRoutePath(`${ORIGIN}/?example=ci`, "/", ORIGIN)).toBeUndefined();
    expect(docsRoutePath(`${ORIGIN}/docsy`, "/", ORIGIN)).toBeUndefined();
  });
});

describe("prefersLessData", () => {
  it("reads Save-Data and 2G connections", () => {
    expect(prefersLessData({ connection: { saveData: true } })).toBe(true);
    expect(prefersLessData({ connection: { effectiveType: "slow-2g" } })).toBe(true);
    expect(prefersLessData({ connection: { effectiveType: "4g" } })).toBe(false);
    expect(prefersLessData({})).toBe(false);
  });
});

describe("createPrefetcher", () => {
  const setup = (lessData = false) => {
    const layout = { name: "DocsLayout" };
    const page = vi.fn(() => Promise.resolve({}));
    const resolve = vi.fn(() => ({ matched: [{ components: { default: layout } }, { components: { default: page } }] }));
    return { page, resolve, prefetcher: createPrefetcher(resolve, () => lessData) };
  };

  it("calls each lazy loader once and skips loaded components", () => {
    const { page, prefetcher } = setup();
    prefetcher.prefetch("/docs/ci");
    prefetcher.prefetch("/docs/ci");
    expect(page).toHaveBeenCalledTimes(1);
  });

  it("does nothing when the reader saves data", () => {
    const { page, resolve, prefetcher } = setup(true);
    prefetcher.prefetch("/docs/ci");
    expect(resolve).not.toHaveBeenCalled();
    expect(page).not.toHaveBeenCalled();
  });

  it("retries a loader whose prefetch failed", async () => {
    const page = vi.fn(() => Promise.reject(new Error("offline")));
    const prefetcher = createPrefetcher(
      () => ({ matched: [{ components: { default: page } }] }),
      () => false,
    );
    prefetcher.prefetch("/docs/ci");
    await Promise.resolve();
    await Promise.resolve();
    prefetcher.prefetch("/docs/ci");
    expect(page).toHaveBeenCalledTimes(2);
  });
});
