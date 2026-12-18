import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import {
  DEFAULT_TARGETS,
  eventsToNdjson,
  exampleLink,
  exampleSeed,
  extractExamples,
  filterPickerPages,
  pickExample,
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
