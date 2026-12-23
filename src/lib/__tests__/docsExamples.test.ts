import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import {
  DEFAULT_TARGETS,
  eventsToNdjson,
  exampleLink,
  exampleSeed,
  extractExamples,
  extractLiveBlocks,
  filterPickerPages,
  formatFor,
  gradeExpectations,
  pickExample,
  seedFingerprint,
  splitEvents,
  pickerPages,
  type DocsExample,
} from "@/lib/docsExamples";
import { pageToc } from "@/docs/markdown";
import { supportedSiems } from "@/types/SIEMs";

const F = "```";
const PAGE = `---
title: A page
---

## Encoded commands

${F}sigma live targets="splunk@splunk_windows,kusto@microsoft_xdr"
title: Encoded PowerShell
detection:
  sel:
    CommandLine|contains: ' -enc '
  condition: sel
${F}
${F}json events
[{"_expect": true, "_note": "an attacker", "CommandLine": "powershell -enc AAA"}, {"_expect": false, "CommandLine": "dir"}]
${F}
${F}yaml pipeline target="kusto"
name: Kusto only
${F}

${F}yaml pipeline
name: Every target
${F}

Text between fences ends the example.

${F}yaml filter
title: Not part of it
${F}

## Encoded commands

${F}sigma live tutorial
title: Broken on purpose
${F}

### Allow the backup tool

${F}sigma live
title: Fixed
${F}
${F}yaml filter
title: Backup tool
${F}
`;

describe("extractExamples", () => {
  const examples = extractExamples(PAGE);

  it("leaves out exercises", () => {
    expect(examples.map((e) => e.title)).toEqual(["Encoded PowerShell", "Fixed"]);
  });

  it("takes the fences straight after the rule, and stops at text", () => {
    const [first] = examples;
    expect(first.events).toContain('"_expect": true');
    expect(first.pipelines).toEqual([{ yaml: "name: Kusto only\n", target: "kusto" }, { yaml: "name: Every target\n" }]);
    expect(first.filters).toEqual([]);
    expect(examples[1].filters).toEqual(["title: Backup tool\n"]);
  });

  it("records targets, with the docs' default when the fence names none", () => {
    expect(examples[0].targets).toEqual(["splunk@splunk_windows", "kusto@microsoft_xdr"]);
    expect(examples[1].targets).toEqual(DEFAULT_TARGETS);
  });

  it("gives each example its heading id, as the page's table of contents does", () => {
    expect(examples.map((e) => e.section?.id)).toEqual(["encoded-commands", "allow-the-backup-tool"]);
    expect(pageToc(PAGE).map((h) => h.id)).toEqual(["encoded-commands", "encoded-commands-1", "allow-the-backup-tool"]);
  });

  it("ignores headings inside fences", () => {
    const md = `## Real\n\n${F}sigma live\ntitle: A\n## not a heading\n${F}\n`;
    expect(extractExamples(md)[0]).toMatchObject({ section: { id: "real" }, rule: "title: A\n## not a heading\n" });
  });
});

describe("pickExample and exampleLink", () => {
  const examples = extractExamples(PAGE);
  it.each([
    [undefined, "Encoded PowerShell"],
    ["allow-the-backup-tool", "Fixed"],
    ["no-such-section", "Encoded PowerShell"],
  ])("section %s opens %s", (section, title) => {
    expect(pickExample(examples, section)?.title).toBe(title);
  });

  it("is undefined for a page without examples", () => {
    expect(pickExample([], "x")).toBeUndefined();
  });

  it("builds a readable link", () => {
    expect(exampleLink("deeper/dcsync")).toBe("/?example=deeper/dcsync");
    expect(exampleLink("deeper/dcsync", "allow-named-accounts")).toBe("/?example=deeper/dcsync&section=allow-named-accounts");
  });
});

describe("eventsToNdjson", () => {
  it("drops the page's expectations and writes one event per line", () => {
    expect(eventsToNdjson('[{"_expect": true, "_note": "x", "a": 1}, {"b": "two"}]')).toBe('{"a":1}\n{"b":"two"}');
  });
  it.each([[undefined], [""], ["not json"], ["[]"], ["[1, 2]"]])("is null for %j", (input) => {
    expect(eventsToNdjson(input)).toBeNull();
  });
  it("takes a single object", () => {
    expect(eventsToNdjson('{"a": 1}')).toBe('{"a":1}');
  });
});

describe("splitEvents", () => {
  it("keeps the page's expectations alongside each NDJSON line", () => {
    expect(splitEvents('[{"_expect": true, "_note": "x", "a": 1}, {"b": 2}, {"_expect": "match", "c": 3}, {"_expect": false, "d": 4}]')).toEqual({
      ndjson: '{"a":1}\n{"b":2}\n{"c":3}\n{"d":4}',
      expectations: [{ expect: true, note: "x" }, {}, { expect: true }, { expect: false }],
    });
  });
  it("skips non-objects without shifting the expectations", () => {
    expect(splitEvents('[1, {"_expect": false, "a": 1}]')?.expectations).toEqual([{ expect: false }]);
  });
});

describe("gradeExpectations", () => {
  const expectations = [{ expect: true, note: "attacker" }, { expect: false, note: "admin" }, {}, { expect: true }];
  it("counts events that behave as the page expects", () => {
    expect(gradeExpectations(expectations, [0, 2, 3])).toEqual({ passing: 3, graded: 3, wrong: [] });
  });
  it("names the missed events and false positives", () => {
    expect(gradeExpectations(expectations, [1])).toEqual({
      passing: 0,
      graded: 3,
      wrong: [
        { index: 0, note: "attacker", verdict: "missed" },
        { index: 1, note: "admin", verdict: "false-positive" },
        { index: 3, note: undefined, verdict: "missed" },
      ],
    });
  });
});

describe("formatFor", () => {
  it.each<[string | undefined, string, string | undefined]>([
    [undefined, "splunk", undefined],
    ["savedsearches", "splunk", "savedsearches"],
    ["splunk:savedsearches,esql:siem_rule_ndjson", "esql", "siem_rule_ndjson"],
    ["splunk:savedsearches", "esql", undefined],
    ["ruler, splunk:savedsearches", "splunk", "savedsearches"],
    ["ruler, splunk:savedsearches", "loki", "ruler"],
  ])("%j for %s is %j", (attr, target, format) => {
    expect(formatFor(attr, target)).toBe(format);
  });
});

describe("seedFingerprint", () => {
  const state = { siem: "splunk", pipelines: ["splunk_windows"], files: [{ name: "r", content: "title: x\n", type: "sigma" }], events: null };
  it("is stable and changes with any edit", () => {
    expect(seedFingerprint(state)).toBe(seedFingerprint({ ...state, files: [...state.files] }));
    expect(seedFingerprint(state)).not.toBe(seedFingerprint({ ...state, files: [{ ...state.files[0], content: "title: y\n" }] }));
    expect(seedFingerprint(state)).not.toBe(seedFingerprint({ ...state, pipelines: [] }));
    expect(seedFingerprint(state)).not.toBe(seedFingerprint({ ...state, events: "{}" }));
    expect(seedFingerprint(state)).not.toBe(seedFingerprint({ ...state, format: "savedsearches" }));
  });
});

describe("exampleSeed", () => {
  const [first, fixed] = extractExamples(PAGE);

  it("selects the first target and its built-in pipelines", () => {
    const seed = exampleSeed(first, "deeper/encoded");
    expect(seed).toMatchObject({ name: "Encoded PowerShell", siem: "splunk", pipelines: ["splunk_windows"], origin: "deeper/encoded#encoded-commands" });
    // The Kusto-only pipeline does not apply to Splunk
    expect(seed.files.map((f) => [f.name, f.type])).toEqual([
      ["encoded_powershell", "sigma"],
      ["docs_pipeline", "pipeline"],
    ]);
    expect(seed.events).toBe('{"CommandLine":"powershell -enc AAA"}\n{"CommandLine":"dir"}');
    expect(seed.expectations).toEqual([{ expect: true, note: "an attacker" }, { expect: false }]);
    expect(seed.format).toBeUndefined();
  });

  it("takes the fence's output format for the target it opens on", () => {
    const seed = exampleSeed({ ...first, format: "splunk:savedsearches" }, "deeper/encoded");
    expect(seed.format).toBe("savedsearches");
    expect(exampleSeed({ ...first, format: "splunk:savedsearches" }, "deeper/encoded", "kusto").format).toBeUndefined();
  });

  it("reads the format attribute from the fence", () => {
    expect(extractExamples('## A\n\n```sigma live targets="splunk" format="savedsearches"\ntitle: x\n```\n')[0].format).toBe("savedsearches");
  });

  it("includes a target's own pipelines when opened for it", () => {
    const seed = exampleSeed(first, "deeper/encoded", "kusto@microsoft_xdr");
    expect(seed.siem).toBe("kusto");
    expect(seed.files.filter((f) => f.type === "pipeline").map((f) => f.content)).toEqual(["name: Kusto only\n", "name: Every target\n"]);
  });

  it("carries filters and no events when the page has none", () => {
    const seed = exampleSeed(fixed, "deeper/encoded");
    expect(seed.files.map((f) => f.type)).toEqual(["sigma", "filter"]);
    expect(seed.events).toBeNull();
  });
});

describe("the picker", () => {
  const ex = (title: string, rule = ""): DocsExample => ({ title, rule, pipelines: [], filters: [], targets: ["splunk"] });
  const catalog = {
    sqlite: [ex("Hunt in SQLite")],
    "deeper/dcsync": [ex("DCSync by a user", "SubjectUserName: adm"), ex("DCSync allowed accounts")],
    "deeper/encoded": [ex("Encoded PowerShell", "CommandLine|base64offset")],
  };
  const order = [
    { path: "first-rule", title: "Your first rule", group: "Getting started" },
    { path: "deeper/encoded", title: "Encoded commands", group: "Execution", attack: ["T1027"] },
    { path: "deeper/dcsync", title: "DCSync", group: "Credential access", attack: ["T1003.006"] },
    { path: "sqlite", title: "SQLite", group: "Other targets" },
  ];
  const pages = pickerPages(catalog, order);

  it("lists technique pages first, in nav order, and skips pages without examples", () => {
    expect(pages.map((p) => p.path)).toEqual(["deeper/encoded", "deeper/dcsync", "sqlite"]);
  });

  it.each([
    ["", ["deeper/encoded", "deeper/dcsync", "sqlite"], 4],
    ["t1003", ["deeper/dcsync"], 2],
    ["allowed", ["deeper/dcsync"], 1],
    ["commandline", ["deeper/encoded"], 1],
    ["dcsync user", ["deeper/dcsync"], 1],
    ["nothing matches", [], 0],
  ])("search %j", (query, paths, count) => {
    const shown = filterPickerPages(pages, query);
    expect(shown.map((p) => p.path)).toEqual(paths);
    expect(shown.reduce((n, p) => n + p.examples.length, 0)).toBe(count);
  });
});

describe("the docs pages", () => {
  const dir = fileURLToPath(new URL("../../docs/pages", import.meta.url));
  const files = (readdirSync(dir, { recursive: true }) as string[]).filter((f) => f.endsWith(".md"));
  const siems = new Set(supportedSiems.map((s) => s.id));

  it.each(files.filter((f) => f.startsWith("deeper/")))("%s has an example to open in the Studio", (file) => {
    expect(extractExamples(readFileSync(join(dir, file), "utf8")).length).toBeGreaterThan(0);
  });

  // One written before its rule, or after a paragraph, shows as plain code and never applies
  it.each(files)("%s: every events, pipeline and filter fence belongs to a live block", (file) => {
    const source = readFileSync(join(dir, file), "utf8");
    const written = source.match(/^(?:> ?)?```(?:json events|yaml pipeline|yaml filter)\b/gm)?.length ?? 0;
    const attached = extractLiveBlocks(source).reduce((n, b) => n + (b.events ? 1 : 0) + b.pipelines.length + b.filters.length, 0);
    expect(attached).toBe(written);
  });

  it.each(files)("%s: every example opens on a Studio target, under a real heading", (file) => {
    const source = readFileSync(join(dir, file), "utf8");
    const ids = new Set(pageToc(source).map((h) => h.id));
    for (const example of extractExamples(source)) {
      expect(siems, example.title).toContain(exampleSeed(example, file).siem);
      if (example.section) expect(ids, example.title).toContain(example.section.id);
      if (example.events) expect(eventsToNdjson(example.events), `${example.title} events`).not.toBeNull();
    }
  });
});

describe("live blocks in a folded answer", () => {
  const page = `## Exercise

${F}sigma live exercise
title: Broken
${F}

Before reading on, try to fix it.

## The fix

> [!SUCCESS]- Show the fixed rule
> The modifier does it.
>
> ${F}sigma live
> title: Fixed
> detection:
>   selection:
>     CommandLine|windash|contains: '-urlcache'
> ${F}
> ${F}json events
> [{"_expect": true, "CommandLine": "x"}]
> ${F}

${F}bash
> not a quote
${F}
`;
  const blocks = extractLiveBlocks(page);

  it("reads a fence inside a callout, with its events", () => {
    expect(blocks.map((b) => b.title)).toEqual(["Broken", "Fixed"]);
    expect(blocks[1].rule).toBe("title: Fixed\ndetection:\n  selection:\n    CommandLine|windash|contains: '-urlcache'\n");
    expect(blocks[1].events).toContain('"_expect": true');
    expect(blocks[1].section?.id).toBe("the-fix");
  });

  it("marks the exercise's section as asking the reader, and the answer's as not", () => {
    expect(blocks.map((b) => b.asks)).toEqual([true, false]);
  });
});
