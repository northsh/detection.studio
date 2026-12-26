import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expandRecordings, recordedTests } from "@/docs/recordings";

const PAGES = resolve(import.meta.dir, "../../docs/pages");

describe("expandRecordings", () => {
  it("links each test to its replay, with the clip's length and the rules that matched", () => {
    const out = expandRecordings('a\n\n<LabsRecordings tests="T1548.002-3 T1490-5" />\n\nb');
    expect(out).toContain("| Atomic Red Team test | Rules matched |");
    expect(out).toMatch(/\| \[Bypass UAC using Fodhelper\]\(\/labs\/replay\?test=T1548\.002-3\), \d+:\d\d video \| \d+, up to \w+ \|/);
    expect(out).toMatch(/\(\/labs\/replay\?test=T1490-5\) \|/);
    expect(out).not.toContain("<LabsRecordings");
  });

  it("stops on a test Labs doesn't have", () => {
    expect(() => expandRecordings('<LabsRecordings tests="T1490-999" />')).toThrow("T1490-999");
  });

  it("leaves a page without the line alone", () => {
    expect(expandRecordings("# Title\n\ntext")).toBe("# Title\n\ntext");
  });

  it("finds a recording for every test the docs name", () => {
    const pages = (readdirSync(PAGES, { recursive: true }) as string[]).filter((f) => f.endsWith(".md")).map((f) => readFileSync(join(PAGES, f), "utf8"));
    const named = pages.filter((p) => p.includes("<LabsRecordings"));
    expect(named.length).toBeGreaterThan(40);
    for (const page of named) {
      const ids = recordedTests(page);
      expect(ids.length).toBeGreaterThan(0);
      expect(new Set(ids).size).toBe(ids.length);
      expect(expandRecordings(page)).not.toContain("<LabsRecordings");
    }
  });
});
