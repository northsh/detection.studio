import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import type { LabsIndex, LabsTechnique } from "@/lib/labs";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";
import { ruleAtoms, ruleFields, type RuleFacts } from "../atoms";
import { createCorpus } from "../corpus";
import { recordedTechniques, splitByTest, techniquesOf } from "../recordings";

const detection = (text: string) => yaml.load(text);

describe("ruleAtoms", () => {
  it("lists fields with values from maps, lists of maps and keywords, without modifiers, wildcards or case", () => {
    const atoms = ruleAtoms(
      detection(`
selection:
  Image|endswith: ['\\CertUtil.exe']
  Hash: null
other:
  - CommandLine|contains|all: ['*urlcache*', urlcache]
  - EventID: 1
keywords: [Mimikatz]
condition: 1 of them
timeframe: 5m`),
    );
    expect(atoms).toEqual([
      { field: "Image", value: "\\certutil.exe" },
      { field: "CommandLine", value: "urlcache" },
      { field: "EventID", value: "1" },
      { field: "", value: "mimikatz" },
    ]);
  });

  it("copes with a detection that is half typed", () => {
    for (const d of [undefined, null, "x", { selection: null }, { selection: [null] }, ["a"]]) expect(() => [ruleAtoms(d), ruleFields(d)]).not.toThrow();
    expect(ruleFields(detection("selection:\n  Image:\n  Hash: null"))).toEqual(["Image", "Hash"]);
  });
});

/** Twelve process rules, one of which is about certutil, and a DNS rule */
function corpus() {
  const texts = [
    ["Certutil download", "s: { Image|endswith: '\\certutil.exe', CommandLine|contains: [urlcache, verifyctl] }"],
    ["Certutil decode", "s: { Image|endswith: '\\certutil.exe', CommandLine|contains: '-decode' }"],
    ["Mimikatz", "s: { CommandLine|contains: 'sekurlsa::logonpasswords' }"],
    ...Array.from({ length: 9 }, (_, i) => [`Tool ${i}`, `s: { Image|endswith: '\\tool${i}.exe', EventID: 1 }`]),
  ];
  const facts: RuleFacts = { fields: [], values: [], rules: [] };
  const id = (list: string[], v: string) => (list.includes(v) ? list.indexOf(v) : list.push(v) - 1);
  const index = texts.map(([title, text], i) => {
    facts.rules.push(ruleAtoms(detection(text)).flatMap((a) => [id(facts.fields, a.field), id(facts.values, a.value)]));
    return { id: `id-${i}`, title, logsource: { product: "windows", category: "process_creation" } } as unknown as SigmaRule;
  });
  return createCorpus(index, facts);
}
const logsource = { product: "windows", category: "process_creation" };

describe("createCorpus", () => {
  it("counts the rules that read each field and spots a misspelt one", () => {
    const { fields, peers } = corpus().compare({ logsource, detection: detection("s: { CommandLne: x, image: y, EventID: 1, Own: z }") });
    expect(peers).toBe(12);
    expect(fields).toEqual([
      { field: "CommandLne", rules: 0, meant: "CommandLine" },
      { field: "image", rules: 0, meant: "Image" },
      { field: "EventID", rules: 9 },
      { field: "Own", rules: 0 },
    ]);
  });

  it("says nothing about fields when there are too few rules to compare with", () => {
    const { fields, peers } = corpus().compare({ logsource: { service: "dns" }, detection: detection("s: { CommandLne: x }") });
    expect(peers).toBe(0);
    expect(fields).toEqual([{ field: "CommandLne", rules: 0 }]);
  });

  it("puts the rule with the most and rarest values in common first", () => {
    const { similar } = corpus().compare({ logsource, detection: detection("s: { Image|endswith: '\\certutil.exe', CommandLine|contains: urlcache }") });
    expect(similar.map((s) => s.rule.title)).toEqual(["Certutil download", "Certutil decode"]);
    expect(similar[0].shared).toEqual(["urlcache", "\\certutil.exe"]);
  });

  it("finds a value inside a longer one, and ignores a shared event ID", () => {
    expect(
      corpus()
        .compare({ logsource, detection: detection("s: { CommandLine|contains: sekurlsa }") })
        .similar.map((s) => s.rule.title),
    ).toEqual(["Mimikatz"]);
    expect(corpus().compare({ logsource, detection: detection("s: { EventID: 1 }") }).similar).toEqual([]);
  });

  it("names the published rule with the same id, and leaves it out of the similar ones", () => {
    const { upstream, similar } = corpus().compare({ id: "id-0", logsource, detection: detection("s: { CommandLine: urlcache }") });
    expect(upstream?.title).toBe("Certutil download");
    expect(similar.map((s) => s.rule.title)).not.toContain("Certutil download");
  });
});

describe("recordings", () => {
  const index = { tests: ["T1003.001-1", "T1003.001-10", "T1003.006-1", "T1059-1"].map((id) => ({ id })) } as LabsIndex;

  it("reads techniques from tags and adds the sub-techniques of a parent", () => {
    expect(techniquesOf(["attack.credential-access", "attack.t1003.001", "attack.T1003.001", "car.2016", 3])).toEqual(["T1003.001"]);
    expect(techniquesOf("attack.t1003")).toEqual([]);
    expect(recordedTechniques(["attack.t1003"], index)).toEqual(["T1003.001", "T1003.006"]);
    expect(recordedTechniques(["attack.t1003.006", "attack.t1999"], index)).toEqual(["T1003.006"]);
  });

  it("shares a technique's events out over its tests", () => {
    const technique = {
      events: [{ a: 1 }, { a: 2 }, { a: 3 }],
      rules: { r1: { title: "One" }, r2: { title: "Two" } },
      tests: {
        "T1003.001-1": {
          rules: [
            { id: "r1", event: 2 },
            { id: "r2", event: 0 },
            { id: "r2", event: 2 },
          ],
        },
        "T1003.001-10": { rules: [] },
      },
    } as unknown as LabsTechnique;
    const [first, ...rest] = splitByTest(technique, index.tests, { matches: [{ index: 2 }] as any });
    expect(rest).toEqual([]);
    expect(first.events).toEqual([{ a: 1 }, { a: 3 }]);
    expect(first.matched).toEqual([1]);
    expect(first.caughtBy).toEqual(["One", "Two"]);
  });
});
