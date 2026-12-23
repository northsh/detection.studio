import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { expandLogs, logsToCollect } from "@/docs/logsToCollect";
import { extractLiveBlocks } from "@/lib/docsExamples";

const page = (...rules: string[]) => rules.map((r) => "```sigma live\n" + r + "\n```\n").join("\ntext\n");
const rule = (logsource: string, selection: string) =>
  `title: T\nlogsource:\n${logsource.replace(/^/gm, "  ")}\ndetection:\n  selection:\n${selection.replace(/^/gm, "    ")}\n  condition: selection`;
const SECURITY = "product: windows\nservice: security";
const PROCESS = "product: windows\ncategory: process_creation";

describe("logsToCollect", () => {
  it("names the audit subcategory of each Security event", () => {
    expect(logsToCollect(page(rule(SECURITY, "EventID: 4769")))).toEqual([
      { log: "Security 4769, on domain controllers", collect: 'Audit "Kerberos Service Ticket Operations" for success' },
    ]);
  });

  it("joins events that share a subcategory", () => {
    const rows = logsToCollect(page(rule(SECURITY, "EventID:\n  - 4625\n  - 4624\n  - 1102")));
    expect(rows).toEqual([
      { log: "Security 1102", collect: "Written by default" },
      { log: "Security 4624 and 4625", collect: 'Audit "Logon" for success and failure' },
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
    expect(expandLogs(md)).toStartWith("| Log | Setting |\n| --- | --- |\n| Windows process creation |");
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
