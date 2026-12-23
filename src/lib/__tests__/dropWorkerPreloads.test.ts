import { describe, expect, it } from "bun:test";
import { dropWorkerPreloads } from "@/lib/plugins/siteFiles";

describe("dropWorkerPreloads", () => {
  it("drops worker chunks and keeps every other link", () => {
    const app = '<link rel="modulepreload" crossorigin href="/assets/app-Dh3IxQ2l.js">';
    const css = '<link rel="stylesheet" href="/assets/worker-notes-a1.css">';
    const workers = ["worker-xp-61vnS.js", "searchWorker-i4ebPV_3.js"].map((f) => `<link rel="modulepreload" crossorigin href="/assets/${f}">`).join("");
    expect(dropWorkerPreloads(app + workers + css)).toBe(app + css);
  });
});
