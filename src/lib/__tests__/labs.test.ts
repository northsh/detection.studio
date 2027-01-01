/** The Labs helpers, and the committed data the import script wrote. */
import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import {
  clock,
  currentMoment,
  eventFields,
  filterTests,
  labsFacets,
  markWords,
  suggest,
  type LabsFilter,
  conditions,
  labsSeed,
  logName,
  mainRun,
  filmOf,
  eventCues,
  eventRows,
  eventSummary,
  invokeAtomic,
  exitText,
  matchTimeline,
  platformOf,
  runMatrix,
  skipIdleTo,
  systemList,
  systemName,
  techniqueOf,
  platformsOf,
  runOn,
  systemWanted,
  type LabsTest,
  type LabsDetail,
  type LabsIndex,
  type LabsSetups,
  type LabsTechnique,
  joinLines,
} from "@/lib/labs";

const dir = path.resolve(__dirname, "../../../public/labs");
const index: LabsIndex = JSON.parse(readFileSync(path.join(dir, "index.json"), "utf8"));
const setups: LabsSetups = JSON.parse(readFileSync(path.join(dir, "setups.json"), "utf8"));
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
    const films = filterTests(index, { has: ["film"], system: ["windows"] });
    expect(films.length).toBeGreaterThan(0);
    expect(films.every((t) => t.film && t.platform === "windows")).toBe(true);
    const desktop = filterTests(index, { system: ["windows-11"] });
    expect(desktop.length).toBeGreaterThan(200);
    expect(desktop.every((t) => t.on.includes("windows-11"))).toBe(true);
    expect(filterTests(index, { tactic: ["impact"] }).every((t) => t.tactics.includes("impact"))).toBe(true);
  });

  it("takes several values of a filter and counts what each would leave", () => {
    const size = (f: LabsFilter) => filterTests(index, f).length;
    expect(size({ tactic: ["impact", "discovery"] })).toBeGreaterThan(size({ tactic: ["discovery"] }));
    expect(size({ has: ["film", "rules"] })).toBeLessThan(size({ has: ["film"] }));
    const counts = labsFacets(index, { tactic: ["impact"], level: ["high"] });
    expect(counts.level.high).toBe(size({ tactic: ["impact"], level: ["high"] }));
    expect(counts.tactic.discovery).toBe(size({ tactic: ["discovery"], level: ["high"] }));
  });

  it("puts the closest matches first and sorts by rules", () => {
    expect(filterTests(index, { search: "mshta" })[0].name.toLowerCase()).toContain("mshta");
    const rules = filterTests(index, {}, "rules").map((t) => t.rules);
    expect(rules).toEqual([...rules].sort((a, b) => b - a));
    expect(filterTests(index, { search: "c++ (.*" })).toEqual([]);
  });

  it("suggests tactics and techniques, and marks the words found", () => {
    expect(suggest(index, "credential")[0]).toMatchObject({ kind: "tactic", id: "credential-access" });
    expect(suggest(index, "T1059.003")[0]).toMatchObject({ kind: "technique", id: "T1059.003" });
    expect(suggest(index, " ")).toEqual([]);
    expect(markWords("Run mshta.exe", "MSHTA")).toEqual([
      { text: "Run ", hit: false },
      { text: "mshta", hit: true },
      { text: ".exe", hit: false },
    ]);
  });

  it("names systems and times", () => {
    expect(systemName("windows-server-2022", "windows")).toBe("Windows Server 2022");
    expect(systemName("domain-on-dc", "windows")).toBe("Windows domain");
    expect(systemName("ubuntu-24.04", "linux")).toBe("Ubuntu 24.04");
    expect(systemName(undefined, "linux")).toBe("Linux");
    expect(systemName(undefined, "macos")).toBe("macOS");
    expect(systemName("macos-15", "macos")).toBe("macOS 15");
    expect(systemList(["macos-15", "ubuntu-24.04"])).toBe("macOS 15, Ubuntu 24.04");
    expect(systemList(["windows-11", "windows-server-2022", "windows-server-2025"])).toBe("Windows Server 2022 and 2025, Windows 11");
    expect(systemList(["domain-controller", "windows-server-2022"])).toBe("Windows Server 2022, Windows domain");
    expect(systemList(["debian-13", "ubuntu-24.04"])).toBe("Debian 13, Ubuntu 24.04");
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

  it("times only the matches that are all this test's", () => {
    const hit = { event: 0, matches: 1, caused: true };
    const marks = matchTimeline([
      { ...hit, id: "b", at: [105] },
      { ...hit, id: "a", at: [100, 101.5] },
      { ...hit, id: "c", at: [90], shared: ["T1-2"] },
      { ...hit, id: "d", at: [90], own: true },
      { ...hit, id: "e", at: [90], caused: undefined },
    ]);
    expect(marks).toEqual([
      { rule: "a", offset: 0 },
      { rule: "a", offset: 1.5 },
      { rule: "b", offset: 5 },
    ]);
    expect(
      matchTimeline([
        { ...hit, id: "a", at: [100] },
        { ...hit, id: "b", at: [36_365] },
      ]),
    ).toEqual([]);
  });
});

describe("labs search and commands", () => {
  it("finds a name whatever its hyphens", () => {
    const names = filterTests(index, { search: "clickfix" }).map((t) => t.name);
    expect(names.some((n) => n.includes("ClickFix"))).toBe(true);
    expect(names.some((n) => n.includes("Click-Fix"))).toBe(true);
  });

  it("asks for prerequisites and cleanup only when the test has them", () => {
    expect(invokeAtomic("T1010", "abc")).toBe("Invoke-AtomicTest T1010 -TestGuids abc");
    expect(invokeAtomic("T1010", "abc", { needs: ["A file"], cleanup: true }).split("\n")).toEqual([
      "Invoke-AtomicTest T1010 -TestGuids abc -GetPrereqs",
      "Invoke-AtomicTest T1010 -TestGuids abc",
      "Invoke-AtomicTest T1010 -TestGuids abc -Cleanup",
    ]);
  });
});

describe("labs events", () => {
  it("puts each event once, in the order they were logged, with its rules", () => {
    const events = [{ TimeCreated: "2026-12-22T02:00:05.5Z" }, { timestamp: Date.parse("2026-12-22T02:00:01Z") / 1000 }];
    const hit = { matches: 1, at: [0] };
    const rows = eventRows(
      [
        { ...hit, id: "a", event: 0 },
        { ...hit, id: "b", event: 1 },
        { ...hit, id: "c", event: 0 },
      ],
      events,
    );
    expect(rows.map((r) => r.rules)).toEqual([["b"], ["a", "c"]]);
  });

  it("keeps the logged spacing in a replay, and fits the rest into it", () => {
    const at = (...times: number[]) => times.map((t) => ({ event: {}, at: t, rules: [] }));
    expect(eventCues(at(100, 102), 3, 10)).toEqual([3, 5]);
    // Logged at once: far enough apart to see
    expect(eventCues(at(100, 100), 3, 10)).toEqual([3, 3.9]);
    for (const rows of [at(0, 5000, 9000), at(0, 0, 0, 0, 0, 0), at(0, 900, 900, 900)]) {
      const cues = eventCues(rows, 1, 4);
      expect(cues[0]).toBe(1);
      expect(cues.at(-1)).toBeLessThanOrEqual(4);
      expect(cues).toEqual([...cues].sort((a, b) => a - b));
    }
    expect(eventCues([], 0, 1)).toEqual([]);
  });

  it("sums up every published event", () => {
    expect(eventSummary({ type: "EXECVE", a0: "chmod", a10: "z", a2: "f", a1: "+x" })).toBe("chmod +x f z");
    expect(eventSummary({ EventID: 13, TargetObject: "HKCU\\Run\\a", Details: "b.exe", Image: "reg.exe" })).toBe("HKCU\\Run\\a = b.exe");
    const empty = [...pages.values()].flatMap((t) => t.events).filter((e) => !eventSummary(e));
    expect(empty).toEqual([]);
  });

  it("lists the fields rules read first and drops empty ones", () => {
    const fields = eventFields({ Company: "Contoso", CommandLine: "whoami", Hashes: "", EventID: 1 });
    expect(fields.map((f) => f.name)).toEqual(["EventID", "CommandLine", "Company"]);
  });

  it("makes a Studio workspace from a rule and its event", () => {
    const rule = { title: "A rule", level: "high", source: "labs", path: "rules/windows/a_rule.yml", log: "process_creation" } as const;
    const seed = labsSeed("T1010-1", rule, "title: A rule", '{"EventID":1}', "esql");
    expect(seed).toMatchObject({ name: "A rule", siem: "esql", events: '{"EventID":1}', origin: "labs/T1010-1/a_rule" });
    expect(seed.files).toEqual([{ name: "a_rule", content: "title: A rule", type: "sigma" }]);
  });
});

describe("labs runs", () => {
  const run = { exit: 0, events: 5, rules: [] };
  const known: LabsSetups = {
    systems: {
      "server-a": { platform: "windows", name: "Server A", kind: "server" },
      "desktop-b": { platform: "windows", name: "Desktop B", kind: "desktop" },
      "a-in-domain": { platform: "windows", name: "Server A in a domain", kind: "domain" },
      penguin: { platform: "linux", name: "Penguin", kind: "server" },
    },
    setups: {
      stock: { platform: "windows", description: "", sensors: [] },
      "sysmon-x": { platform: "windows", description: "", sensors: ["audit-policy", "command-lines", "powershell", "sysmon"] },
      cluster: { platform: "linux", description: "", sensors: ["auditd", "falco"] },
    },
    configurations: {},
  };
  const test = {
    platforms: ["windows"],
    system: "desktop-b",
    logging: "stock",
    runs: [
      { ...run, system: "desktop-b", logging: "sysmon-x", events: 90 },
      { ...run, system: "desktop-b", logging: "stock" },
    ],
  } as unknown as LabsDetail;

  it("puts systems without a run last, and only those of the test's platforms", () => {
    const matrix = runMatrix(test, known);
    expect(matrix.systems.map((s) => [s.id, s.recorded])).toEqual([
      ["desktop-b", true],
      ["server-a", false],
    ]);
    expect(matrix.setups).toEqual(["stock", "sysmon-x"]);
    expect(matrix.run("desktop-b", "sysmon-x")?.events).toBe(90);
    expect(matrix.run("server-a", "stock")).toBeUndefined();
  });

  it("starts with the page's own run, or the one that logged most", () => {
    expect(mainRun(test)?.logging).toBe("stock");
    expect(mainRun({ ...test, system: undefined })?.logging).toBe("sysmon-x");
    expect(mainRun({ ...test, runs: [] })).toBeUndefined();
  });

  it("shows the film of the chosen run, or another one of the test", () => {
    const film = (system: string) => ({ file: system, seconds: 5, system, command: "", exit: 0, idle: [] as [number, number][], moments: [] });
    const on = (system: string) => ({ ...run, system, logging: "stock" });
    const filmed = { ...test, clips: [film("ubuntu-24.04"), film("macos-15")] };
    expect(filmOf(filmed, on("macos-15"))?.system).toBe("macos-15");
    expect(filmOf(filmed, on("debian-13"))?.system).toBe("ubuntu-24.04");
    expect(filmOf(test, on("macos-15"))).toBeUndefined();
  });

  it("says what was on, and names rare sensors only where they ran", () => {
    const on = (logging: string) => conditions({ ...run, system: "", logging }, known).map((c) => `${c.sensor} ${c.on}`);
    expect(on("stock").every((c) => c.endsWith("false"))).toBe(true);
    expect(on("sysmon-x")).toContain("sysmon true");
    expect(on("sysmon-x")).toContain("more-logs false");
    expect(on("cluster")).toEqual(["auditd true", "sysmon false", "falco true"]);
  });

  it("says that the lab stopped a test, and gives other exit codes as they are", () => {
    expect(exitText(124)).toBe("Stopped at the time limit, exit code 124");
    expect(exitText(1)).toBe("Exit code 1");
  });

  it("knows the platform of every system", () => {
    for (const [id, system] of Object.entries(setups.systems)) expect([id, platformOf(id)]).toEqual([id, system.platform as "windows"]);
  });

  it("knows the system, setup and configuration of every run", () => {
    for (const page of pages.values())
      for (const t of Object.values(page.tests))
        for (const r of t.runs) {
          expect(setups.systems[r.system]).toBeDefined();
          expect(setups.setups[r.logging]).toBeDefined();
          if (r.configuration) expect(setups.configurations[r.configuration]).toBeDefined();
        }
    for (const c of Object.values(setups.configurations)) expect(Boolean(c.text) !== Boolean(c.url)).toBe(true);
  });
});

describe("labs data", () => {
  it("has a page for every listed test, and no other", () => {
    const listed = index.tests.map((t) => t.id).sort();
    expect([...pages.values()].flatMap((p) => Object.keys(p.tests)).sort()).toEqual(listed);
    for (const t of index.tests) expect(pages.get(techniqueOf(t.id)!)!.tests[t.id].rules.filter((h) => h.caused)).toHaveLength(t.rules);
  });

  it("points every match at a rule and an event", () => {
    for (const page of pages.values())
      for (const test of Object.values(page.tests))
        for (const hit of test.rules) {
          expect(page.rules[hit.id]).toBeDefined();
          expect(page.events[hit.event]).toBeDefined();
        }
  });

  it("finds each test recorded on a Mac, those that ran on Linux as well included", () => {
    const mac = index.tests.filter((t) => t.on.includes("macos-15"));
    expect(mac.length).toBeGreaterThan(50);
    expect(
      filterTests(index, { system: ["macos"] })
        .map((t) => t.id)
        .sort(),
    ).toEqual(mac.map((t) => t.id).sort());
    expect(labsFacets(index, {}).system.macos).toBe(mac.length);
    for (const t of mac) {
      const test = pages.get(techniqueOf(t.id)!)!.tests[t.id];
      const run = test.runs.find((r) => r.system === "macos-15")!;
      expect(conditions(run, setups)).toEqual([{ sensor: "endpoint-security", label: "Endpoint Security", on: true }]);
      expect(test.platforms).toContain("macos");
    }
  });

  it("keeps the times of two platforms apart", () => {
    const both = [...pages.values()].flatMap((p) => Object.values(p.tests)).filter((t) => t.rules.some((h) => h.on));
    expect(both.length).toBeGreaterThan(0);
    for (const t of both) {
      expect(t.rules.every((h) => h.on !== t.platform)).toBe(true);
      const elsewhere = new Set(t.rules.filter((h) => h.on).map((h) => h.id));
      expect(matchTimeline(t.rules).some((m) => elsewhere.has(m.rule))).toBe(false);
    }
  });

  it("names the file of every clip, with its moments inside it", () => {
    for (const t of index.tests.filter((t) => t.seconds)) {
      const clips = pages.get(techniqueOf(t.id)!)!.tests[t.id].clips!;
      expect(t.film).toBe(clips[0].file);
      expect(new Set(clips.map((c) => c.system)).size).toBe(clips.length);
      for (const clip of clips) {
        expect(clip.file).toMatch(new RegExp(`^${t.id.replace(".", "\\.")}-[0-9a-f]{8}$`));
        expect(clip.moments.every((m) => m.at > 0 && m.at < clip.seconds && m.text)).toBe(true);
      }
    }
  });

  it("holds nothing of what labs keeps private", () => {
    const text = [readFileSync(path.join(dir, "index.json"), "utf8"), ...[...pages.values()].map((p) => JSON.stringify(p))].join("\n");
    expect(text).not.toMatch(/also_on_normal|northsh\/labs|LABWIN/i);
    // The tests Labs wrote itself are numbered from 1001
    expect(index.tests.every((t) => Number(t.id.split("-")[1]) < 1001)).toBe(true);
    expect(text).not.toMatch(/"T\d{4}(\.\d{3})?-[1-9]\d{3}"/);
    expect([...pages.values()].some((p) => Object.values(p.tests).some((t) => t.rules.some((h) => h.caused && !h.shared && !h.own)))).toBe(true);
  });
});

it("joins lines broken inside a sentence, and keeps paragraphs and lists", () => {
  expect(joinLines("A tar file\nwithin an image.\n\nThen:\n- one\n- two\n")).toBe("A tar file within an image.\n\nThen:\n- one\n- two");
});

describe("a test on several systems", () => {
  const t = { id: "T1-1", platform: "linux", system: "ubuntu-24.04", on: ["ubuntu-24.04", "debian-13", "macos-15"] } as LabsTest;
  it("opens on the system the list is filtered by", () => {
    expect([systemWanted(t, []), systemWanted(t, ["linux"]), systemWanted(t, ["macos"]), systemWanted(t, ["debian-13"])]).toEqual([
      undefined,
      undefined,
      "macos-15",
      "debian-13",
    ]);
    expect(platformsOf(t)).toEqual(["linux", "macos"]);
  });
  it("finds the run an address names", () => {
    const run = (system: string, logging: string, events: number) => ({ system, logging, events, exit: 0, rules: [] });
    const test = { system: "a", logging: "x", runs: [run("a", "x", 1), run("a", "y", 9), run("b", "x", 2), run("b", "y", 5)] } as unknown as LabsDetail;
    expect([runOn(test, "a"), runOn(test, "b"), runOn(test, "b:x"), runOn(test, "c")]).toEqual([test.runs[0], test.runs[3], test.runs[2], undefined]);
  });
});
