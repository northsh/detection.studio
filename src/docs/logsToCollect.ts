/**
 * The "Logs to collect" table of a technique page, worked out from the page's
 * own live rules: one row per log they read, with the setting that produces it.
 * `<LogsToCollect />` on a line of its own becomes the table when the page is
 * compiled (vite.config.ts) and in its markdown copy (docsMarkdownPlugin.ts),
 * so a rule added to a page brings its log with it.
 *
 * Audit subcategories come from SigmaHQ's guide to the Security log
 * (documentation/logsource-guides/windows/service/security.md), Sysmon's event
 * IDs and defaults from its own documentation.
 */
import { parseAllDocuments } from "yaml";
import { extractLiveBlocks } from "../lib/docsExamples.ts";

export interface LogRow {
  log: string;
  collect: string;
}

const SYSMON = "[Sysmon](/docs/coverage/telemetry#sysmon)";
const COMMAND_LINES = "[command lines on](/docs/coverage/telemetry#windows-audit-policy)";
const SYSLOG = "[forwarded over syslog](/docs/coverage/telemetry#syslog-and-appliances)";

/** Fields of a process_creation rule that Sysmon event 1 has and Security 4688 doesn't */
const NOT_IN_4688 = ["OriginalFileName", "ParentCommandLine", "Hashes", "CurrentDirectory", "Description", "Product", "Company"];

/** Security event ID → the audit subcategory that writes it, and what else it needs */
const AUDIT: Record<number, { subcategory: string; on: "success" | "failure" | "success and failure"; also?: string }> = {
  4616: { subcategory: "Security State Change", on: "success" },
  4624: { subcategory: "Logon", on: "success" },
  4625: { subcategory: "Logon", on: "failure" },
  4662: { subcategory: "Directory Service Access", on: "success", also: "an auditing entry on the object" },
  4698: { subcategory: "Other Object Access Events", on: "success" },
  4738: { subcategory: "User Account Management", on: "success" },
  4741: { subcategory: "Computer Account Management", on: "success" },
  4768: { subcategory: "Kerberos Authentication Service", on: "success" },
  4769: { subcategory: "Kerberos Service Ticket Operations", on: "success" },
  4771: { subcategory: "Kerberos Authentication Service", on: "failure" },
  4776: { subcategory: "Credential Validation", on: "success and failure" },
  4887: { subcategory: "Certification Services", on: "success", also: "`CA\\AuditFilter`" },
  5136: { subcategory: "Directory Service Changes", on: "success", also: "an auditing entry on the object" },
  5145: { subcategory: "Detailed File Share", on: "success" },
  // Microsoft's WFP documentation gives the first, SigmaHQ's guide the second
  5447: { subcategory: "Filtering Platform Policy Change", on: "success", also: '"Other Policy Change Events"' },
};

/** Events a domain controller writes. 4738 and 4741 cover local accounts elsewhere, which no rule here is about */
const ON_DCS = [4662, 4738, 4741, 4768, 4769, 4771, 5136];

/** "product/category/service" → the row, for every log source with one answer */
const SOURCES: Record<string, LogRow> = {
  "windows/registry_set/": { log: "Windows registry values", collect: `${SYSMON} event 13 for the keys below, or an EDR sensor` },
  "windows/file_event/": { log: "Windows file creation", collect: `${SYSMON} event 11, or an EDR sensor` },
  "windows/file_rename/": { log: "Windows file renames", collect: "An EDR sensor. Sysmon has no event for a rename." },
  "windows/network_connection/": { log: "Windows network connections", collect: `${SYSMON} event 3, which is off by default, or an EDR sensor` },
  "windows/image_load/": { log: "Windows image loads", collect: `${SYSMON} event 7, which is off by default, or an EDR sensor` },
  "windows/driver_load/": { log: "Windows driver loads", collect: `${SYSMON} event 6, or an EDR sensor` },
  "windows/pipe_created/": { log: "Windows named pipes", collect: `${SYSMON} events 17 and 18` },
  "windows/dns_query/": { log: "Windows DNS queries", collect: `${SYSMON} event 22, or an EDR sensor` },
  "windows/wmi_event/": { log: "WMI event subscriptions", collect: `${SYSMON} events 19, 20 and 21` },
  "windows/ps_script/": { log: "PowerShell script blocks, event 4104", collect: "[Script block logging](/docs/coverage/telemetry#windows-audit-policy)" },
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
  "linux/file_event/": { log: "Linux file creation", collect: "Sysmon for Linux event 11, or an EDR sensor" },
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
  "/webserver/": { log: "Web server access log", collect: "The access log with full query strings, from the server or the proxy in front of it" },
  "vmware//esxi_shell": { log: "ESXi `shell.log`", collect: `The host's logs, ${SYSLOG}` },
  "vmware//vcenter_events": { log: "vCenter events", collect: `vCenter's own log, ${SYSLOG}` },
  "zeek//dce_rpc": { log: "Zeek `dce_rpc.log`", collect: "A Zeek sensor that sees traffic between your hosts" },
};

interface Rule {
  logsource?: Record<string, string>;
  detection?: unknown;
}

/** Every value a detection gives a field, with the names of all fields it reads */
function readDetection(node: unknown, field: string, values: Set<string>, fields: Set<string>) {
  if (Array.isArray(node)) for (const n of node) readDetection(n, field, values, fields);
  else if (node && typeof node === "object")
    for (const [key, value] of Object.entries(node)) {
      const name = key.split("|")[0];
      fields.add(name);
      if (name === field) for (const v of [value].flat()) values.add(String(v));
      readDetection(value, field, values, fields);
    }
}

const list = (items: (string | number)[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`);

/** The rows of the Windows Security log: one per audit subcategory, or per event that needs no setting */
function securityRows(ids: number[]): LogRow[] {
  const groups = new Map<string, number[]>();
  for (const id of ids.sort((a, b) => a - b)) {
    if (id !== 1102 && !AUDIT[id]) throw new Error(`No audit subcategory for Security event ${id}: add it to src/docs/logsToCollect.ts`);
    const key = AUDIT[id]?.subcategory ?? "";
    groups.set(key, [...(groups.get(key) ?? []), id]);
  }
  return [...groups].map(([subcategory, events]) => {
    const log = `Security ${list(events)}${events.every((e) => ON_DCS.includes(e)) ? ", on domain controllers" : events.includes(4887) ? ", on the CA" : ""}`;
    if (!subcategory) return { log, collect: "Written by default" };
    const on = [...new Set(events.map((e) => AUDIT[e].on))];
    const also = events.map((e) => AUDIT[e].also).find(Boolean);
    return { log, collect: `Audit "${subcategory}" for ${on.length > 1 ? "success and failure" : on[0]}${also ? `, plus ${also}` : ""}` };
  });
}

/** One row per log that the page's live rules read, in the order they first appear */
export function logsToCollect(markdown: string): LogRow[] {
  const sources = new Map<string, { ids: Set<string>; types: Set<string>; fields: Set<string> }>();
  for (const block of extractLiveBlocks(markdown))
    for (const doc of parseAllDocuments(block.rule)) {
      const rule = doc.toJS() as Rule | null;
      if (!rule?.logsource || !rule.detection) continue;
      const { product = "", category = "", service = "" } = rule.logsource;
      const key = `${product}/${category}/${service}`;
      const seen = sources.get(key) ?? { ids: new Set(), types: new Set(), fields: new Set() };
      sources.set(key, seen);
      readDetection(rule.detection, "EventID", seen.ids, seen.fields);
      readDetection(rule.detection, "type", seen.types, seen.fields);
    }
  return [...sources].flatMap(([key, { ids, types, fields }]): LogRow[] => {
    const events = [...ids].map(Number);
    if (key === "windows//security") return securityRows(events);
    if (key === "windows//system") return [{ log: `System ${list(events)}`, collect: "Written by default" }];
    if (key === "windows/process_creation/") {
      const missing = NOT_IN_4688.filter((f) => fields.has(f)).map((f) => `\`${f}\``);
      const gap = missing.length ? `. 4688 has no ${missing.length > 1 ? `${missing.slice(0, -1).join(", ")} or ${missing.at(-1)}` : missing[0]}.` : "";
      return [{ log: "Windows process creation", collect: `${SYSMON} event 1, an EDR sensor, or Security 4688 with ${COMMAND_LINES}${gap}` }];
    }
    if (key === "linux//auditd") {
      const ruled = [...types].some((t) => t === "SYSCALL" || t === "PATH");
      return [
        {
          log: "auditd records",
          collect: ruled ? "auditd, with an audit rule for each file or system call the detection reads" : "auditd, with no audit rule needed",
        },
      ];
    }
    const row = SOURCES[key];
    if (!row) throw new Error(`No setting for the log source ${key}: add it to src/docs/logsToCollect.ts`);
    return [row];
  });
}

const TAG = /^<LogsToCollect \/>$/m;

/** The page's markdown with the table in place of its `<LogsToCollect />` line */
export function expandLogs(markdown: string): string {
  if (!TAG.test(markdown)) return markdown;
  const rows = logsToCollect(markdown).map((r) => `| ${r.log} | ${r.collect} |`);
  return markdown.replace(TAG, () => ["| Log | Setting |", "| --- | --- |", ...rows].join("\n"));
}
