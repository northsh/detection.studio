import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { LOG_SECTIONS, logSections } from "@/docs/logSources";
import { expandLogs, logsToCollect, writtenWhen } from "@/docs/logsToCollect";
import { extractLiveBlocks } from "@/lib/docsExamples";

const page = (...rules: string[]) => rules.map((r) => "```sigma live\n" + r + "\n```\n").join("\ntext\n");
const rule = (logsource: string, selection: string) =>
  `title: T\nlogsource:\n${logsource.replace(/^/gm, "  ")}\ndetection:\n  selection:\n${selection.replace(/^/gm, "    ")}\n  condition: selection`;
const SECURITY = "product: windows\nservice: security";
const AUDIT = "[Audit](/docs/sources/windows#audit-policy)";
const PROCESS = "product: windows\ncategory: process_creation";

describe("logsToCollect", () => {
  it("names the audit subcategory of each Security event", () => {
    expect(logsToCollect(page(rule(SECURITY, "EventID: 4769")))).toEqual([
      { key: "windows//security#4769", log: "Security 4769, on domain controllers", collect: `${AUDIT} "Kerberos Service Ticket Operations" for success` },
    ]);
  });

  it("gives each event its own row", () => {
    const rows = logsToCollect(page(rule(SECURITY, "EventID:\n  - 4625\n  - 1102")));
    expect(rows.map((r) => [r.key, r.collect])).toEqual([
      ["windows//security#4625", `${AUDIT} "Logon" for failure`],
      ["windows//security#1102", "Written whatever the audit policy says"],
    ]);
  });

  it("names the fields Security 4688 doesn't have", () => {
    const [row] = logsToCollect(page(rule(PROCESS, "OriginalFileName: a.exe\nParentCommandLine|contains: b")));
    expect(row.collect).toEndWith("4688 has no `OriginalFileName` or `ParentCommandLine`.");
    expect(logsToCollect(page(rule(PROCESS, "Image: a.exe")))[0].collect).not.toContain("4688 has no");
  });

  it("lists a log once, and reads every rule of a correlation", () => {
    const second = rule("product: aws\nservice: cloudtrail", "eventName: StopLogging");
    expect(logsToCollect(page(rule(PROCESS, "Image: a"), `${rule(PROCESS, "Image: b")}\n---\n${second}`))).toHaveLength(2);
  });

  it("refuses an event or a log source it has no setting for", () => {
    expect(() => logsToCollect(page(rule(SECURITY, "EventID: 9999")))).toThrow("9999");
    expect(() => logsToCollect(page(rule("product: nope", "a: b")))).toThrow("nope");
  });

  it("puts the table where the tag is", () => {
    const md = `<LogsToCollect />\n\n${page(rule(PROCESS, "Image: a"))}`;
    expect(expandLogs(md)).toStartWith(
      "| Log | Written when | Setting |\n| --- | --- | --- |\n| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) |",
    );
    expect(expandLogs("no tag")).toBe("no tag");
  });
});

describe("the technique pages", () => {
  for (const folder of ["deeper", "advanced"]) {
    const dir = resolve(__dirname, "../../docs/pages", folder);
    for (const file of readdirSync(dir)) {
      const source = readFileSync(join(dir, file), "utf8");
      if (!extractLiveBlocks(source).length) continue;
      it(`${folder}/${file} lists its logs`, () => {
        expect(source).toContain("\n<LogsToCollect />\n");
        expect(logsToCollect(source).length).toBeGreaterThan(0);
      });
    }
  }
});

describe("the log source sections", () => {
  for (const [key, { page: path, heading, url }] of Object.entries(LOG_SECTIONS)) {
    if (!path) {
      it(`links ${heading} to its reference (${key})`, () => {
        expect(url).toStartWith("https://learn.microsoft.com/en-us/");
        expect(writtenWhen(key).split(/\s+/).length).toBeLessThanOrEqual(26);
      });
      continue;
    }
    it(`${path} covers ${heading} (${key})`, () => {
      const source = readFileSync(resolve(__dirname, "../../docs/pages", `${path}.md`), "utf8");
      const section = source.split(`\n## ${heading}\n`)[1]?.split("\n## ")[0] ?? "";
      expect(writtenWhen(key).split(/\s+/).length).toBeLessThanOrEqual(26);
      expect(section).toMatch(/^\| Setting \| .+ \|$/m);
      expect(section).toContain("\n<RulesReading source=");
      expect(expandLogs(section)).not.toContain("RulesReading");
    });
  }

  it("links a rule to the sections on its events", () => {
    const logsource = { product: "windows", service: "security" };
    expect(logSections({ logsource, detection: { a: { EventID: [4769, 9999] } } })).toEqual([
      { label: "4769 service tickets", url: LOG_SECTIONS["windows//security#4769"].url },
    ]);
    expect(logSections({ logsource: { product: "nope" } })).toEqual([]);
  });
});
