/** The deploy's cleanup: which stored files go, against a storage API stood in for by a fake fetch. */
import { afterEach, describe, expect, it } from "bun:test";
// @ts-expect-error a plain Node script, run by the deploy job without a build
import { bunnyTime, planPrune, remoteFiles } from "../../../scripts/bunny-prune.mjs";

const DAY = 86_400_000;
const NOW = Date.parse("2026-12-21T12:00:00Z");

describe("planPrune", () => {
  const remote = [
    { path: "index.html", changed: NOW },
    { path: "assets/app-NEW.js", changed: NOW },
    { path: "assets/app-LAST.js", changed: NOW - 2 * DAY },
    { path: "assets/app-OLD.js", changed: NOW - 20 * DAY },
    { path: "lab/vm/rootfs/aa.bin.zst", changed: NOW - 3 * DAY },
    { path: "docs/removed/index.html", changed: NOW - DAY },
    { path: "assets/undated.js", changed: Number.NaN },
  ];
  const local = ["index.html", "assets/app-NEW.js"];

  it("keeps recent chunks of earlier builds, and deletes old ones and removed pages", () => {
    expect(planPrune(remote, local, NOW)).toEqual({ remove: ["assets/app-OLD.js", "docs/removed/index.html"], kept: 3 });
  });

  it("leaves the rule pages, which another script writes", () => {
    expect(planPrune([{ path: "rules/a.html", changed: NOW - 90 * DAY }], local, NOW)).toEqual({ remove: [], kept: 0 });
  });

  it("leaves every file of the new build", () => {
    expect(
      planPrune(
        remote,
        remote.map((file) => file.path),
        NOW,
      ).remove,
    ).toEqual([]);
  });
});

describe("the storage listing", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  it("walks folders and reads dates as UTC", async () => {
    const listings: Record<string, unknown[]> = {
      "https://storage.example/zone/": [
        { ObjectName: "index.html", IsDirectory: false, LastChanged: "2026-12-21T11:00:00.000" },
        { ObjectName: "assets", IsDirectory: true },
      ],
      "https://storage.example/zone/assets/": [{ ObjectName: "app-1.js", IsDirectory: false, LastChanged: "2026-12-01T00:00:00.000" }],
    };
    globalThis.fetch = (async (url: string) => new Response(JSON.stringify(listings[url] ?? []), { status: url in listings ? 200 : 404 })) as typeof fetch;
    expect(await remoteFiles("https://storage.example/zone", { AccessKey: "k" })).toEqual([
      { path: "index.html", changed: Date.parse("2026-12-21T11:00:00Z") },
      { path: "assets/app-1.js", changed: Date.parse("2026-12-01T00:00:00Z") },
    ]);
    expect(bunnyTime("2026-12-21T11:00:00Z")).toBe(Date.parse("2026-12-21T11:00:00Z"));
  });
});
