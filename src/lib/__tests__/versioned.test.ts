import { describe, expect, it } from "bun:test";
import { versioned } from "@/lib/versioned";

describe("versioned", () => {
  it("adds the build to a fixed-name URL, after any query it has", () => {
    expect(versioned("/sigma-rules-index.json", "abc123")).toBe("/sigma-rules-index.json?v=abc123");
    expect(versioned("/changelogs/manifest.json?x=1", "abc123")).toBe("/changelogs/manifest.json?x=1&v=abc123");
  });

  it("leaves the URL alone when the build is unknown", () => {
    expect(versioned("/lab/sigmahq-linux.json", "")).toBe("/lab/sigmahq-linux.json");
  });
});
