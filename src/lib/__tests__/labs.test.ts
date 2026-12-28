/** The Labs helpers, and the committed data the import script wrote. */
import { describe, expect, it } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import {
  clock,
  currentMoment,
  eventFields,
  filterTests,
  isExclusive,
  labsSeed,
  logName,
  matchTimeline,
  skipIdleTo,
  systemName,
  techniqueOf,
  type LabsIndex,
  type LabsTechnique,
} from "@/lib/labs";

const dir = path.resolve(__dirname, "../../../public/labs");
const index: LabsIndex = JSON.parse(readFileSync(path.join(dir, "index.json"), "utf8"));
const pages = new Map<string, LabsTechnique>(
  readdirSync(path.join(dir, "techniques")).map((f) => [f.replace(".json", ""), JSON.parse(readFileSync(path.join(dir, "techniques", f), "utf8"))]),
);

describe("labs list", () => {
  it("puts clips first and keeps the rest in order", () => {
    const all = filterTests(index, {});
    const clips = index.tests.filter((t) => t.seconds).length;
    expect(all).toHaveLength(index.tests.length);
    expect(all.slice(0, clips).every((t) => t.seconds)).toBe(true);
    expect(all.slice(clips).some((t) => t.seconds)).toBe(false);
  });

  it("finds by id, name and technique name, with every word", () => {
    expect(filterTests(index, { search: "T1059.003-4" })[0].id).toBe("T1059.003-4");
    expect(filterTests(index, { search: "print blackbyte" }).map((t) => t.id)).toContain("T1059.003-4");
    expect(filterTests(index, { search: "mshta zzz" })).toEqual([]);
    expect(filterTests(index, { video: true, platform: "linux" })).toEqual([]);
    expect(filterTests(index, { tactic: "impact" }).every((t) => t.tactics.includes("impact"))).toBe(true);
  });

  it("names systems and times", () => {
    expect(systemName("windows-server-2022", "windows")).toBe("Windows Server 2022");
    expect(systemName("domain-on-dc", "windows")).toBe("Windows domain");
    expect(systemName("ubuntu-24.04", "linux")).toBe("Ubuntu 24.04");
    expect(systemName(undefined, "linux")).toBe("Linux");
    expect(logName("ps_script")).toBe("PowerShell script");
    expect(logName("process_creation")).toBe("Process creation");
    expect(clock(47.6)).toBe("0:47");
    expect(clock(61)).toBe("1:01");
  });

  it("reads a technique from a test id and refuses anything else", () => {
    expect(techniqueOf("T1059.003-4")).toBe("T1059.003");
    expect(techniqueOf("T1010-1")).toBe("T1010");
    expect(techniqueOf("../index")).toBeNull();
    expect(techniqueOf("T1010")).toBeNull();
  });
});

describe("labs playback", () => {
  it("jumps over a still stretch once, short of its end", () => {
    const idle: [number, number][] = [[8.8, 42.8]];
    expect(skipIdleTo(9, idle)).toBeNull();
    expect(skipIdleTo(9.9, idle)).toBeCloseTo(41.8);
    expect(skipIdleTo(41.8, idle)).toBeNull();
    expect(skipIdleTo(44, idle)).toBeNull();
  });

  it("follows the moments", () => {
    const moments = [{ at: 3 }, { at: 7.2 }];
    expect(currentMoment(0, moments)).toBe(-1);
    expect(currentMoment(3, moments)).toBe(0);
    expect(currentMoment(9, moments)).toBe(1);
  });

  it("times only the matches this test alone can have caused", () => {
    const hit = { event: 0, matches: 1 };
    const marks = matchTimeline([
      { ...hit, id: "b", at: [105] },
      { ...hit, id: "a", at: [100, 101.5] },
      { ...hit, id: "c", at: [90], shared: ["T1-2"] },
      { ...hit, id: "d", at: [90], own: true },
    ]);
    expect(marks).toEqual([
      { rule: "a", offset: 0 },
      { rule: "a", offset: 1.5 },
      { rule: "b", offset: 5 },
    ]);
  });
});

describe("labs events", () => {
  it("lists the fields rules read first and drops empty ones", () => {
    const fields = eventFields({ Company: "Contoso", CommandLine: "whoami", Hashes: "", EventID: 1 });
    expect(fields.map((f) => f.name)).toEqual(["EventID", "CommandLine", "Company"]);
  });

  it("makes a Studio workspace from a rule and its event", () => {
    const rule = { title: "A rule", level: "high", source: "labs", path: "rules/windows/a_rule.yml", log: "process_creation" } as const;
    const seed = labsSeed("T1010-1", rule, "title: A rule", { EventID: 1 }, "esql");
    expect(seed).toMatchObject({ name: "A rule", siem: "esql", events: '{"EventID":1}', origin: "labs/T1010-1/a_rule" });
    expect(seed.files).toEqual([{ name: "a_rule", content: "title: A rule", type: "sigma" }]);
  });
});

describe("labs data", () => {
  it("has a page for every listed test, and no other", () => {
    const listed = index.tests.map((t) => t.id).sort();
    expect([...pages.values()].flatMap((p) => Object.keys(p.tests)).sort()).toEqual(listed);
    for (const t of index.tests) expect(pages.get(techniqueOf(t.id)!)!.tests[t.id].rules).toHaveLength(t.rules);
  });

  it("points every match at a rule and an event", () => {
    for (const page of pages.values())
      for (const test of Object.values(page.tests))
        for (const hit of test.rules) {
          expect(page.rules[hit.id]).toBeDefined();
          expect(page.events[hit.event]).toBeDefined();
        }
  });

  it("ships the files of every clip, with moments inside it", () => {
    for (const t of index.tests.filter((t) => t.seconds)) {
      const clip = pages.get(techniqueOf(t.id)!)!.tests[t.id].clip!;
      for (const file of [`${t.id}.mp4`, `${t.id}.webp`, `${t.id}-small.webp`]) expect(existsSync(path.join(dir, "clips", file)), file).toBe(true);
      expect(clip.moments.length).toBeGreaterThan(0);
      expect(clip.moments.every((m) => m.at > 0 && m.at < clip.seconds && m.text)).toBe(true);
    }
  });

  it("holds nothing of what labs keeps private", () => {
    const text = [readFileSync(path.join(dir, "index.json"), "utf8"), ...[...pages.values()].map((p) => JSON.stringify(p))].join("\n");
    expect(text).not.toMatch(/also_on_normal|northsh\/labs|LABWIN/i);
    // The tests Labs wrote itself are numbered from 1001
    expect(index.tests.every((t) => Number(t.id.split("-")[1]) < 1001)).toBe(true);
    expect(text).not.toMatch(/"T\d{4}(\.\d{3})?-[1-9]\d{3}"/);
    expect([...pages.values()].some((p) => Object.values(p.tests).some((t) => t.rules.some(isExclusive)))).toBe(true);
  });
});
