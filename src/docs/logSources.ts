/**
 * The handbook section that covers each log a rule can read: when its events
 * are written, when they aren't, and the setting that turns them on. The table
 * of logs on a technique page, the section's own list of rules and the rule
 * browser all link through this list.
 *
 * Keys are "product/category/service" from a rule's logsource, with "#<event ID>"
 * where one log holds events with separate settings (Security and System).
 */
import { slugify } from "./syntax.ts";

interface Section {
  /** The docs page, as in src/docs/nav.ts */
  page: string;
  /** The text of the section's heading */
  heading: string;
}

const PAGES: Record<string, Record<string, string>> = {
  "sources/windows-security": {
    "windows//security#1102": "1102 Security log cleared",
    "windows//security#4616": "4616 system time changes",
    "windows//security#4624": "4624 successful logons",
    "windows//security#4625": "4625 failed logons",
    "windows//security#4698": "4698 scheduled tasks created",
    "windows//security#5145": "5145 share access checks",
    "windows//security#5447": "5447 filtering platform filters",
  },
  "sources/active-directory": {
    "windows//security#4662": "4662 directory object access",
    "windows//security#4738": "4738 user account changes",
    "windows//security#4741": "4741 computer accounts created",
    "windows//security#4768": "4768 ticket-granting tickets",
    "windows//security#4769": "4769 service tickets",
    "windows//security#4771": "4771 failed pre-authentication",
    "windows//security#4776": "4776 NTLM validation",
    "windows//security#4887": "4887 certificates issued",
    "windows//security#5136": "5136 directory object changes",
  },
  "sources/windows-endpoint": {
    "windows/process_creation/": "Process creation",
    "windows/process_access/": "Process access",
    "windows/network_connection/": "Network connections",
    "windows/dns_query/": "DNS queries",
    "windows/image_load/": "Image loads",
    "windows/driver_load/": "Driver loads",
    "windows/file_event/": "File creation",
    "windows/file_rename/": "File renames",
    "windows/registry_set/": "Registry values",
    "windows/pipe_created/": "Named pipes",
    "windows/wmi_event/": "WMI subscriptions",
  },
  "sources/windows-channels": {
    "windows//system#104": "System 104 log cleared",
    "windows//system#7045": "System 7045 service installs",
    "windows/ps_script/": "PowerShell 4104 script blocks",
    "windows//windefend": "Defender Antivirus",
    "windows//firewall-as": "Windows Firewall",
    "windows//bits-client": "BITS client",
    "windows//ldap": "LDAP client traces",
  },
  "sources/linux-macos": {
    "linux/process_creation/": "Linux process creation",
    "linux//auditd": "auditd records",
    "linux/file_event/": "Linux file creation",
    "linux/network_connection/": "Linux network connections",
    "linux//syslog": "Linux system log",
    "linux//sshd": "sshd logins",
    "macos/process_creation/": "macOS process creation",
  },
  "sources/servers": {
    "kubernetes/application/audit": "Kubernetes audit log",
    "/webserver/": "Web server access log",
    "postgresql//postgresql": "PostgreSQL server log",
    "vmware//esxi_shell": "ESXi shell log",
    "vmware//vcenter_events": "vCenter events",
    "zeek//dce_rpc": "Zeek DCE-RPC log",
  },
  "sources/microsoft-365": { "m365//audit": "Unified audit log", "m365//exchange": "Exchange mailbox and admin events" },
  "sources/okta": { "okta//okta": "System Log event triggers" },
  "sources/entra-id": { "azure//auditlogs": "Audit log triggers", "azure//signinlogs": "Sign-in log triggers" },
  "sources/aws": { "aws//cloudtrail": "CloudTrail event triggers" },
  "sources/github": { "github//audit": "Audit log event triggers" },
  "sources/google-workspace": { "gcp//google_workspace.admin": "Admin audit event triggers" },
};

export const LOG_SECTIONS: Record<string, Section> = Object.fromEntries(
  Object.entries(PAGES).flatMap(([page, sections]) => Object.entries(sections).map(([key, heading]) => [key, { page, heading }])),
);
// A rule with a category and no product reads the same event on Linux and macOS
LOG_SECTIONS["/process_creation/"] = LOG_SECTIONS["linux/process_creation/"];

// SigmaHQ's catch-all for every registry event
LOG_SECTIONS["windows/registry_event/"] = LOG_SECTIONS["windows/registry_set/"];

/** The handbook link for a log, or undefined when no section covers it */
export function logSection(key: string): string | undefined {
  const section = LOG_SECTIONS[key];
  return section && `/docs/${section.page}#${slugify(section.heading)}`;
}

/** Channels whose events each have a setting of their own, so a key names the event */
const PER_EVENT = ["windows//security", "windows//system"];

/** Every value a detection gives a field, with the names of all fields it reads */
export function readDetection(node: unknown, field: string, values = new Set<string>(), fields = new Set<string>()) {
  if (Array.isArray(node)) for (const n of node) readDetection(n, field, values, fields);
  else if (node && typeof node === "object")
    for (const [key, value] of Object.entries(node)) {
      const name = key.split("|")[0];
      fields.add(name);
      if (name === field) for (const v of [value].flat()) values.add(String(v));
      readDetection(value, field, values, fields);
    }
  return { values, fields };
}

/** The keys of the logs a rule reads */
export function logKeys(rule: { logsource?: unknown; detection?: unknown }): string[] {
  const { product = "", category = "", service = "" } = (rule.logsource ?? {}) as Record<string, string>;
  const key = `${product}/${category}/${service}`;
  if (!PER_EVENT.includes(key)) return [key];
  return [...readDetection(rule.detection, "EventID").values].map((id) => `${key}#${id}`);
}

/** The handbook sections on the logs a rule reads */
export function logSections(rule: { logsource?: unknown; detection?: unknown }): { label: string; url: string }[] {
  return logKeys(rule).flatMap((key) => (LOG_SECTIONS[key] ? { label: LOG_SECTIONS[key].heading, url: logSection(key)! } : []));
}
