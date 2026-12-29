/**
 * The links between the handbook's rules and the logs they read, both ways,
 * worked out from the live rules when a page is compiled (vite.config.ts) and
 * in its markdown copy (docsMarkdownPlugin.ts):
 *
 * - `<LogsToCollect />` on a technique page becomes one row per log its rules
 *   read. Each links to the log's section or to Microsoft's reference
 *   (logSources.ts), and says when the event is written.
 * - `<RulesReading source="<key>" />` in a log's section becomes the list of
 *   pages with a rule that reads it.
 *
 * Audit subcategories come from SigmaHQ's guide to the Security log
 * (documentation/logsource-guides/windows/service/security.md), Sysmon's event
 * IDs and defaults from its own documentation.
 */
import { readdirSync, readFileSync } from "node:fs";
import { parseAllDocuments } from "yaml";
import { extractLiveBlocks } from "../lib/docsExamples.ts";
import { LOG_SECTIONS, logKeys, logSection, readDetection } from "./logSources.ts";

const PAGES_DIR = new URL("./pages/", import.meta.url);

export interface LogRow {
  /** The key of its section in logSources.ts */
  key: string;
  log: string;
  collect: string;
}
type Setting = Omit<LogRow, "key">;

const SYSMON = "[Sysmon](/docs/sources/windows-endpoint)";
const AUDIT_POLICY = "[Audit](/docs/sources/windows#audit-policy)";
const AUDIT_ENTRY = "[an auditing entry](/docs/sources/active-directory#audit-entries-on-objects) on the object";
const COMMAND_LINES = "[command lines on](/docs/sources/windows#audit-policy)";
const SYSLOG = "[forwarded over syslog](/docs/coverage/telemetry#syslog-and-appliances)";

/** Fields of a process_creation rule that Sysmon event 1 has and Security 4688 doesn't */
const NOT_IN_4688 = ["OriginalFileName", "ParentCommandLine", "Hashes", "CurrentDirectory", "Description", "Product", "Company"];

/** Security event ID → the audit subcategory that writes it, and what else it needs */
const AUDIT: Record<number, { subcategory: string; on: "success" | "failure" | "success and failure"; also?: string }> = {
  4624: { subcategory: "Logon", on: "success" },
  4625: { subcategory: "Logon", on: "failure" },
  4662: { subcategory: "Directory Service Access", on: "success", also: AUDIT_ENTRY },
  4698: { subcategory: "Other Object Access Events", on: "success" },
  4738: { subcategory: "User Account Management", on: "success" },
  4741: { subcategory: "Computer Account Management", on: "success" },
  4768: { subcategory: "Kerberos Authentication Service", on: "success" },
  4769: { subcategory: "Kerberos Service Ticket Operations", on: "success" },
  4771: { subcategory: "Kerberos Authentication Service", on: "failure" },
  4776: { subcategory: "Credential Validation", on: "success and failure" },
  4887: { subcategory: "Certification Services", on: "success", also: "[`CA\\AuditFilter`](/docs/sources/active-directory#certificate-authority-filter)" },
  5136: { subcategory: "Directory Service Changes", on: "success", also: AUDIT_ENTRY },
  5145: { subcategory: "Detailed File Share", on: "success" },
  // SigmaHQ's guide names "Filtering Platform Policy Change", which writes 5441. Microsoft lists 5447 here
  5447: { subcategory: "Other Policy Change Events", on: "success" },
};

/** Events that no audit subcategory switches off */
const ALWAYS_ON = [1102, 4616];

/** Events a domain controller writes. 4738 and 4741 cover local accounts elsewhere, which no rule here is about */
const ON_DCS = [4662, 4738, 4741, 4768, 4769, 4771, 5136];

/** "product/category/service" → the row, for every log source with one answer */
const SOURCES: Record<string, Setting> = {
  "windows/registry_set/": { log: "Windows registry values", collect: `${SYSMON} event 13 for the keys below, or an EDR sensor` },
  "windows/file_event/": { log: "Windows file creation", collect: `${SYSMON} event 11, or an EDR sensor` },
  "windows/file_rename/": { log: "Windows file renames", collect: "An EDR sensor. Sysmon has no event for a rename." },
  "windows/network_connection/": { log: "Windows network connections", collect: `${SYSMON} event 3, which is off by default, or an EDR sensor` },
  "windows/image_load/": { log: "Windows image loads", collect: `${SYSMON} event 7, which is off by default, or an EDR sensor` },
  "windows/driver_load/": { log: "Windows driver loads", collect: `${SYSMON} event 6, or an EDR sensor` },
  "windows/pipe_created/": { log: "Windows named pipes", collect: `${SYSMON} events 17 and 18` },
  "windows/dns_query/": { log: "Windows DNS queries", collect: `${SYSMON} event 22, or an EDR sensor` },
  "windows/wmi_event/": { log: "WMI event subscriptions", collect: `${SYSMON} events 19, 20 and 21` },
  "windows/ps_script/": { log: "PowerShell script blocks, event 4104", collect: "[Script block logging](/docs/sources/windows#audit-policy)" },
  "windows//windefend": { log: "Defender Antivirus", collect: "The `Microsoft-Windows-Windows Defender/Operational` channel, written by default" },
  "windows//bits-client": { log: "BITS client", collect: "The `Microsoft-Windows-Bits-Client/Operational` channel, written by default" },
  "windows//firewall-as": {
    log: "Windows Firewall",
    collect: "The `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` channel, written by default",
  },
  "windows//ldap": { log: "LDAP client traces, event 30", collect: "An EDR sensor or SilkETW reading the `Microsoft-Windows-LDAP-Client` provider" },
  "linux/process_creation/": { log: "Linux process creation", collect: "Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor" },
  "/process_creation/": { log: "Linux and macOS process creation", collect: "An EDR sensor on both, or Sysmon for Linux event 1" },
  "macos/process_creation/": { log: "macOS process creation", collect: "An EDR sensor that reads Apple's Endpoint Security events" },
  "macos/file_event/": { log: "macOS file creation", collect: "An EDR sensor that reads Apple's Endpoint Security events" },
  "linux/file_event/": { log: "Linux file creation", collect: "Sysmon for Linux event 11, which covers new files only, or an EDR sensor" },
  "linux/network_connection/": { log: "Linux network connections", collect: "Sysmon for Linux event 3, or an EDR sensor" },
  "linux//syslog": { log: "Linux system log", collect: `rsyslog or journald, ${SYSLOG}` },
  "linux//sshd": { log: "sshd logins", collect: `\`/var/log/auth.log\` or \`/var/log/secure\`, ${SYSLOG}` },
  "aws//cloudtrail": { log: "CloudTrail management events", collect: "[A multi-region trail](/docs/sources/aws#collecting-the-aws-logs)" },
  "azure//auditlogs": { log: "Entra ID audit log", collect: "[A diagnostic setting](/docs/sources/entra-id#collecting-the-entra-id-logs) with `AuditLogs`" },
  "azure//signinlogs": {
    log: "Entra ID sign-in log",
    collect: "[A diagnostic setting](/docs/sources/entra-id#collecting-the-entra-id-logs) with `SignInLogs`",
  },
  "m365//audit": { log: "Microsoft 365 unified audit log", collect: "The Office 365 Management Activity API, or your SIEM's Microsoft 365 connector" },
  "m365//exchange": { log: "Exchange Online audit log", collect: "The Office 365 Management Activity API, or your SIEM's Microsoft 365 connector" },
  "okta//okta": { log: "Okta System Log", collect: "[Polling or log streaming](/docs/sources/okta#collecting-the-system-log)" },
  "kubernetes/application/audit": { log: "Kubernetes audit log", collect: "An audit policy that logs workload writes at the `Request` level" },
  "postgresql//postgresql": { log: "PostgreSQL server log", collect: `The server's log, ${SYSLOG}. Failed statements are in it by default.` },
  "snowflake//login_history": {
    log: "Snowflake login history",
    collect: "A connector that polls `ACCOUNT_USAGE.LOGIN_HISTORY`, with the `SNOWFLAKE.SECURITY_VIEWER` role",
  },
  "/webserver/": { log: "Web server access log", collect: "The access log with full query strings, from the server or the proxy in front of it" },
  "vmware//esxi_shell": { log: "ESXi `shell.log`", collect: `The host's logs, ${SYSLOG}` },
  "vmware//vcenter_events": { log: "vCenter events", collect: `vCenter's own log, ${SYSLOG}` },
  "zeek//dce_rpc": { log: "Zeek `dce_rpc.log`", collect: "A Zeek sensor that sees traffic between your hosts" },
};

interface Rule {
  logsource?: Record<string, string>;
  detection?: unknown;
}

const list = (items: string[], word: string) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} ${word} ${items.at(-1)}`);

function securityRow(id: number): Setting {
  const audit = AUDIT[id];
  if (ALWAYS_ON.includes(id)) return { log: `Security ${id}`, collect: "Written whatever the audit policy says" };
  if (!audit) throw new Error(`No audit subcategory for Security event ${id}: add it to src/docs/logsToCollect.ts`);
  const log = `Security ${id}${ON_DCS.includes(id) ? ", on domain controllers" : id === 4887 ? ", on the CA" : ""}`;
  return { log, collect: `${AUDIT_POLICY} "${audit.subcategory}" for ${audit.on}${audit.also ? `, plus ${audit.also}` : ""}` };
}

/** The detection rules of a page's live blocks */
const rulesOf = (markdown: string): Rule[] =>
  extractLiveBlocks(markdown)
    .flatMap((block) => parseAllDocuments(block.rule).map((doc) => doc.toJS() as Rule | null))
    .filter((rule): rule is Rule => !!rule?.logsource && !!rule.detection);

/** One row per log that the page's live rules read, in the order they first appear */
export function logsToCollect(markdown: string): LogRow[] {
  const logs = new Map<string, { types: Set<string>; fields: Set<string> }>();
  for (const rule of rulesOf(markdown))
    for (const key of logKeys(rule)) {
      const seen = logs.get(key) ?? { types: new Set<string>(), fields: new Set<string>() };
      logs.set(key, seen);
      readDetection(rule.detection, "type", seen.types, seen.fields);
    }
  const setting = (key: string, types: Set<string>, fields: Set<string>): Setting => {
    const [source, id] = key.split("#");
    if (source === "windows//security") return securityRow(Number(id));
    if (source === "windows//system") return { log: `System ${id}`, collect: "Written by default" };
    if (key === "windows/process_creation/") {
      const missing = NOT_IN_4688.filter((f) => fields.has(f)).map((f) => `\`${f}\``);
      const gap = missing.length ? `. 4688 has no ${list(missing, "or")}.` : "";
      return { log: "Windows process creation", collect: `${SYSMON} event 1, an EDR sensor, or Security 4688 with ${COMMAND_LINES}${gap}` };
    }
    if (key === "linux//auditd") {
      const ruled = [...types].some((t) => t === "SYSCALL" || t === "PATH");
      return {
        log: "auditd records",
        collect: ruled ? "auditd, with an audit rule for each file or system call the detection reads" : "auditd, with no audit rule needed",
      };
    }
    if (!SOURCES[key]) throw new Error(`No setting for the log source ${key}: add it to src/docs/logsToCollect.ts`);
    return SOURCES[key];
  };
  return [...logs].map(([key, { types, fields }]) => ({ key, ...setting(key, types, fields) }));
}

/** A log's "Written when" line, from logSources.ts or from the table in its section */
export function writtenWhen(key: string): string {
  const { page, heading, when } = LOG_SECTIONS[key] ?? {};
  if (when) return when;
  if (!page) throw new Error(`No section for the log source ${key}: add it to src/docs/logSources.ts and write it`);
  const [, section] = readFileSync(new URL(`${page}.md`, PAGES_DIR), "utf8").split(`\n## ${heading}\n`);
  const line = section?.split("\n## ")[0].match(/^\| Written when \| (.+?) \|$/m)?.[1];
  if (!line) throw new Error(`${page}.md has no "Written when" row under "${heading}"`);
  return line;
}

interface PageLink {
  title: string;
  url: string;
}

/** Log key → the technique pages with a live rule that reads it, by title */
function readers(): Map<string, PageLink[]> {
  const out = new Map<string, PageLink[]>();
  for (const folder of ["deeper", "advanced"])
    for (const file of readdirSync(new URL(`${folder}/`, PAGES_DIR)).filter((f) => f.endsWith(".md"))) {
      const markdown = readFileSync(new URL(`${folder}/${file}`, PAGES_DIR), "utf8");
      const title = markdown.match(/^title: "?(.+?)"?$/m)?.[1] ?? file;
      for (const key of new Set(rulesOf(markdown).flatMap(logKeys)))
        out.set(key, [...(out.get(key) ?? []), { title, url: `/docs/${folder}/${file.slice(0, -3)}` }]);
    }
  for (const pages of out.values()) pages.sort((a, b) => a.title.localeCompare(b.title));
  return out;
}

const TAG = /^<LogsToCollect \/>$/m;
const READING = /^<RulesReading source="([^"]+)" \/>$/gm;
/** Longer lists fold */
const SHOWN = 8;

/** The page's markdown with its `<LogsToCollect />` and `<RulesReading />` lines filled in */
export function expandLogs(markdown: string): string {
  let out = markdown;
  if (TAG.test(out)) {
    const rows = logsToCollect(out).map((r) => `| [${r.log}](${logSection(r.key)}) | ${writtenWhen(r.key)} | ${r.collect} |`);
    out = out.replace(TAG, () => ["| Log | Written when | Setting |", "| --- | --- | --- |", ...rows].join("\n"));
  }
  if (!out.includes("<RulesReading ")) return out;
  const pages = readers();
  return out.replace(READING, (_, key: string) => {
    if (!LOG_SECTIONS[key]) throw new Error(`<RulesReading> names ${key}, which src/docs/logSources.ts doesn't have`);
    // A rule with a category and no product reads this log too
    const found = [...(pages.get(key) ?? []), ...(key === "linux/process_creation/" ? (pages.get("/process_creation/") ?? []) : [])];
    if (!found.length) return "";
    const links = found.map((p) => `[${p.title}](${p.url})`);
    if (links.length <= SHOWN) return `Rules that read it: ${links.join(", ")}.`;
    return `<details>\n<summary>${links.length} technique pages with rules that read it</summary>\n\n${links.join(", ")}.\n\n</details>`;
  });
}
