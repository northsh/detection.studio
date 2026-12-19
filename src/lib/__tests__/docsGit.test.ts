import { describe, expect, it } from "bun:test";
import { parseGitLog, parseShallowFile } from "@/lib/plugins/docsGitPlugin";

const A = "a".repeat(40);
const B = "b".repeat(40);
const C = "c".repeat(40);
const D = "d".repeat(40);

describe("parseGitLog", () => {
  it("takes the newest commit as updated and the adding commit as created", () => {
    const log = [
      `@@ ${A} 2026-12-12T10:00:00+00:00`,
      "",
      "M\tsplunk/index.md",
      `@@ ${B} 2026-11-02T09:00:00+00:00`,
      "",
      "M\tsplunk/index.md",
      "A\tci/index.md",
      `@@ ${C} 2026-10-01T08:00:00+00:00`,
      "",
      "A\tsplunk/index.md",
    ].join("\n");
    expect(parseGitLog(log, ["splunk/index.md", "ci/index.md"])).toEqual({
      "splunk/index.md": { updated: "2026-12-12T10:00:00+00:00", created: "2026-10-01T08:00:00+00:00" },
      "ci/index.md": { updated: "2026-11-02T09:00:00+00:00", created: "2026-11-02T09:00:00+00:00" },
    });
  });

  it("follows a page back through renames", () => {
    const log = [
      `@@ ${A} 2026-12-12T10:00:00+00:00`,
      "R098\tdeeper/baselines.md\tmethod/baselines.md",
      `@@ ${B} 2026-11-02T09:00:00+00:00`,
      "M\tdeeper/baselines.md",
      `@@ ${C} 2026-10-01T08:00:00+00:00`,
      "A\tdeeper/baselines.md",
    ].join("\n");
    expect(parseGitLog(log, ["method/baselines.md"])).toEqual({
      "method/baselines.md": { updated: "2026-12-12T10:00:00+00:00", created: "2026-10-01T08:00:00+00:00" },
    });
  });

  it("ignores deleted pages and an older file that once had the same path", () => {
    const log = [
      `@@ ${A} 2026-12-12T10:00:00+00:00`,
      "D\told.md",
      "A\tsqlite.md",
      `@@ ${B} 2026-11-02T09:00:00+00:00`,
      "D\tsqlite.md",
      `@@ ${C} 2026-10-01T08:00:00+00:00`,
      "A\tsqlite.md",
      "A\told.md",
    ].join("\n");
    expect(parseGitLog(log, ["sqlite.md"])).toEqual({
      "sqlite.md": { updated: "2026-12-12T10:00:00+00:00", created: "2026-12-12T10:00:00+00:00" },
    });
  });

  it("gives no dates from a shallow clone's boundary commit", () => {
    const log = [
      `@@ ${A} 2026-12-12T10:00:00+00:00`,
      "M\tci/index.md",
      `@@ ${D} 2026-11-02T09:00:00+00:00`,
      "A\tci/index.md",
      "A\tloki/index.md",
    ].join("\n");
    const boundary = parseShallowFile(`${D}\n`);
    expect(parseGitLog(log, ["ci/index.md", "loki/index.md"], boundary)).toEqual({
      "ci/index.md": { updated: "2026-12-12T10:00:00+00:00" },
    });
  });

  it("returns nothing for empty output", () => {
    expect(parseGitLog("", ["index.md"])).toEqual({});
  });
});
