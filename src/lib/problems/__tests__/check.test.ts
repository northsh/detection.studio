import { describe, expect, it } from "bun:test";
import { createChecker, lineOf, type ProblemFile } from "@/lib/problems/check";
import { CODES, problemsJson, problemsSarif } from "@/lib/problems/export";

const ID = (n: number) => `5f1b1a2e-0000-4000-8000-${String(n).padStart(12, "0")}`;
const RULE = (n: number, more = "", detection = "  sel:\n    Image|endswith: '\\a.exe'\n  condition: sel") =>
  `title: Rule ${n}\nid: ${ID(n)}\n${more}logsource:\n  product: windows\n  category: process_creation\ndetection:\n${detection}\n`;
const FILTER = (rules: string, product = "windows") =>
  `title: Filter\nid: ${ID(900)}\nlogsource:\n  product: ${product}\nfilter:\n  rules:\n    - ${rules}\n  ours:\n    User: svc_backup\n  condition: not ours\n`;
const CORRELATION = (rules: string) =>
  `title: Many\nid: ${ID(800)}\ncorrelation:\n  type: event_count\n  rules:\n    - ${rules}\n  group-by:\n    - User\n  timespan: 5m\n  condition:\n    gte: 10\n`;

const file = (path: string, text: string, type: ProblemFile["type"] = "sigma"): ProblemFile => ({ key: path, path, type, text });
const check = async (...files: ProblemFile[]) => (await createChecker()(files))!.map((p) => `${p.path}:${p.line} ${p.severity} ${p.code}`);

describe("lineOf", () => {
  const text = "# head\ntitle: A\ntags:\n  - x.a\n  - x.b\n---\ntitle: B\ndetection:\n  sel:\n    A|contains:\n      - one\n      - 5\n";
  it.each([
    [0, ["title"], 2],
    [0, ["tags", 1], 5],
    [1, ["detection", "sel", "A|contains", 1], 12],
    [1, ["detection", "sel"], 9],
    // Nothing there: the closest thing above it
    [1, ["detection", "condition"], 8],
    [1, [], 7],
  ] as const)("document %j, %j is on line %j", (document, path, line) => {
    expect(lineOf(text, document, [...path])).toBe(line);
  });
});

describe("one file", () => {
  it("has nothing to say about a good rule", async () => {
    expect(await check(file("a.yml", RULE(1)))).toEqual([]);
  });

  it.each([
    ["a YAML error, on its line", RULE(1).replace("  product", "   product"), "a.yml:5 error yaml"],
    ["an unused selection", RULE(1, "", "  sel:\n    A: 1\n  other:\n    B: 2\n  condition: sel"), "a.yml:9 warning unused-selection"],
    ["an unknown modifier", RULE(1, "", "  sel:\n    A|contain: x\n  condition: sel"), "a.yml:8 error unknown-modifier"],
    ["an unquoted number", RULE(1, "", "  sel:\n    A|contains:\n      - x\n      - 5\n  condition: sel"), "a.yml:10 error value"],
    ["a condition naming nothing", RULE(1, "", "  sel:\n    A: 1\n  condition: sel and more"), "a.yml:9 error condition"],
    ["a bad date", RULE(1, "date: 2026-02-30\n"), "a.yml:3 error invalid-date"],
    ["a missing id", RULE(1).replace(/^id.*\n/m, ""), "a.yml:1 warning missing-id"],
  ])("finds %s", async (_, text, expected) => {
    expect(await check(file("a.yml", text))).toEqual([expected]);
  });

  it("checks pipelines, lab tests and VM files too", async () => {
    expect(
      await check(
        file("p.yml", "name: p\ntransformation: []\n", "pipeline"),
        file("t.yml", "title: t\nsteps:\n  - expect: fire\n", "test"),
        file("v.yml", "image: alpine-3.21-i386\nfiles:\n  a: b\n c\n", "vm"),
      ),
    ).toEqual(["p.yml:2 error pipeline", "t.yml:1 error lab-file", "v.yml:4 error yaml"]);
  });
});

describe("files together", () => {
  it("reports an id that two files share, whatever its case", async () => {
    const found = (await createChecker()([file("a.yml", RULE(1)), file("b.yml", RULE(1).replace(ID(1), ID(1).toUpperCase()))]))!;
    expect(found.map((p) => [p.path, p.line, p.message])).toEqual([
      ["a.yml", 2, "The id is also used in b.yml"],
      ["b.yml", 2, "The id is also used in a.yml"],
    ]);
  });

  it("finds the rules a correlation counts by id and by name", async () => {
    const named = file("b.yml", RULE(2, "name: base\n"));
    expect(await check(file("c.yml", CORRELATION("base"), "correlation"), named)).toEqual([]);
    expect(await check(file("c.yml", CORRELATION(ID(2).toUpperCase()), "correlation"), named)).toEqual([]);
    expect(await check(file("c.yml", CORRELATION("bass"), "correlation"), named)).toEqual(["c.yml:6 error missing-rule"]);
  });

  it("warns about a filter that does not reach the rule it names", async () => {
    const rule = file("r.yml", RULE(1));
    expect(await check(rule, file("f.yml", FILTER(ID(1)), "filter"))).toEqual([]);
    expect(await check(rule, file("f.yml", FILTER(ID(2)), "filter"))).toEqual(["f.yml:7 warning missing-rule"]);
    expect(await check(rule, file("f.yml", FILTER(ID(1), "linux"), "filter"))).toEqual(["f.yml:7 warning filter-target"]);
    expect(await check(rule, file("c.yml", CORRELATION(ID(1)), "correlation"), file("f.yml", FILTER(ID(800)), "filter"))).toEqual([
      "f.yml:7 warning filter-target",
    ]);
  });
});

describe("createChecker", () => {
  it("sees an edit, and a file that went away", async () => {
    const run = createChecker();
    expect(await run([file("a.yml", RULE(1)), file("b.yml", RULE(1))])).toHaveLength(2);
    expect(await run([file("a.yml", RULE(1)), file("b.yml", RULE(2))])).toEqual([]);
    expect(await run([file("a.yml", RULE(1, "level: huge\n"))])).toHaveLength(1);
    expect(await run([])).toEqual([]);
  });

  it("gives up when a newer check starts", async () => {
    // Slow enough to pause between files
    const run = createChecker(() => new Promise((r) => setTimeout(r, 5)));
    const many = Array.from({ length: 2000 }, (_, i) => file(`${i}.yml`, RULE(i, "level: huge\n")));
    const [first, second] = await Promise.all([run(many), run([file("a.yml", RULE(1))])]);
    expect(first).toBeNull();
    expect(second).toEqual([]);
  });
});

describe("exports", () => {
  const files = [file("rules/my rule#1.yml", RULE(1, "level: huge\n")), file("b.yml", RULE(2).replace(/^id.*\n/m, ""))];

  it("writes JSON with counts and no internal keys", async () => {
    const report = JSON.parse(problemsJson((await createChecker()(files))!, 2));
    expect(report).toMatchObject({ files: 2, errors: 1, warnings: 1 });
    expect(report.problems[1]).toEqual({
      path: "rules/my rule#1.yml",
      line: 3,
      severity: "error",
      code: "invalid-level",
      message: "Invalid level value: huge. Expected one of: informational, low, medium, high, critical",
    });
  });

  it("writes SARIF whose results point at their rule, with escaped paths", async () => {
    const [run] = JSON.parse(problemsSarif((await createChecker()(files))!)).runs;
    for (const r of run.results) expect(run.tool.driver.rules[r.ruleIndex].id).toBe(r.ruleId);
    expect(run.results[1].locations[0].physicalLocation).toEqual({ artifactLocation: { uri: "rules/my%20rule%231.yml" }, region: { startLine: 3 } });
    for (const r of run.tool.driver.rules) expect(CODES[r.id]).toBeTruthy();
  });
});
