/**
 * The page that covers each log a rule can read: a section of the handbook, or
 * Microsoft's reference for a Security or Sysmon event. The table
 * of logs on a technique page, the section's own list of rules and the rule
 * browser all link through this list.
 *
 * Keys are "product/category/service" from a rule's logsource, with "#<event ID>"
 * where one log holds events with separate settings (Security and System).
 */
import { slugify } from "./syntax.ts";

interface Section {
  /** The text of the section's heading, or a name for the event */
  heading: string;
  url: string;
  /** The docs page, as in src/docs/nav.ts, when the handbook has a section */
  page?: string;
  /** "Written when" for a log without a section */
  when?: string;
}

const PAGES: Record<string, Record<string, string>> = {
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
    "macos/file_event/": "macOS file creation",
  },
  "sources/servers": {
    "kubernetes/application/audit": "Kubernetes audit log",
    "/webserver/": "Web server access log",
    "postgresql//postgresql": "PostgreSQL server log",
    "snowflake//login_history": "Snowflake login history",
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

const EVENTS = "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/";
const SYSMON = "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-";

/**
 * Security and Sysmon events, which link to Microsoft's reference. The Windows
 * pages of the handbook are setup guides and don't describe single events.
 */
const REFERENCES: Record<string, Section> = {
  "windows//security#1102": {
    heading: "1102 Security log cleared",
    url: `${EVENTS}event-1102`,
    when: "An account clears the Security log on this computer, by any tool",
  },
  "windows//security#4616": {
    heading: "4616 system time changes",
    url: `${EVENTS}event-4616`,
    when: "Any process sets the system clock, including the routine corrections by the Windows Time service",
  },
  "windows//security#4624": {
    heading: "4624 successful logons",
    url: `${EVENTS}event-4624`,
    when: "Windows creates a logon session on this computer for a user, computer or service",
  },
  "windows//security#4625": {
    heading: "4625 failed logons",
    url: `${EVENTS}event-4625`,
    when: "A logon attempt on this computer fails, for any logon type and any reason",
  },
  "windows//security#4662": {
    heading: "4662 directory object access",
    url: `${EVENTS}event-4662`,
    when: "An account uses a right on an Active Directory object whose SACL audits that right for that account",
  },
  "windows//security#4698": {
    heading: "4698 scheduled tasks created",
    url: `${EVENTS}event-4698`,
    when: "A new scheduled task is registered through the Task Scheduler, whichever tool asked for it",
  },
  "windows//security#4738": {
    heading: "4738 user account changes",
    url: `${EVENTS}event-4738`,
    when: "An attribute of a user account changes, in the domain or in a computer's local account database",
  },
  "windows//security#4741": {
    heading: "4741 computer accounts created",
    url: `${EVENTS}event-4741`,
    when: "A new computer object is created in the domain, by a domain join, an admin tool or an attacker's script",
  },
  "windows//security#4768": {
    heading: "4768 ticket-granting tickets",
    url: `${EVENTS}event-4768`,
    when: "A domain controller issues a Kerberos ticket-granting ticket, or refuses one for a reason other than failed pre-authentication",
  },
  "windows//security#4769": {
    heading: "4769 service tickets",
    url: `${EVENTS}event-4769`,
    when: "A domain controller receives a request for a Kerberos service ticket, whether it grants or refuses it",
  },
  "windows//security#4771": {
    heading: "4771 failed pre-authentication",
    url: `${EVENTS}event-4771`,
    when: "A domain controller refuses a ticket-granting ticket because the client's proof of identity failed, such as a wrong or expired password",
  },
  "windows//security#4776": {
    heading: "4776 NTLM validation",
    url: `${EVENTS}event-4776`,
    when: "A computer checks an NTLM logon, successful or not, against an account it holds",
  },
  "windows//security#4887": {
    heading: "4887 certificates issued",
    url: `${EVENTS}audit-certification-services`,
    when: "An AD CS certification authority approves a certificate request and issues the certificate",
  },
  "windows//security#5136": {
    heading: "5136 directory object changes",
    url: `${EVENTS}event-5136`,
    when: "An attribute of an Active Directory object is written and the object's SACL audits writes to that attribute",
  },
  "windows//security#5145": {
    heading: "5145 share access checks",
    url: `${EVENTS}event-5145`,
    when: "A client asks for access to a file, folder or named pipe over a share and Windows checks the request",
  },
  "windows//security#5447": {
    heading: "5447 filtering platform filters",
    url: `${EVENTS}event-5447`,
    when: "A Windows Filtering Platform filter is added or changed, by Windows Firewall or any other program",
  },
  "windows/process_creation/": {
    heading: "Process creation",
    url: `${SYSMON}1-process-creation`,
    when: "A new process starts, logged as Sysmon event 1, Security event 4688 or both",
  },
  "windows/process_access/": {
    heading: "Process access",
    url: `${SYSMON}10-processaccess`,
    when: "Sysmon event 10: a process opens another process and the configuration includes that source, target or access mask",
  },
  "windows/network_connection/": {
    heading: "Network connections",
    url: `${SYSMON}3-network-connection`,
    when: "Sysmon event 3: a process makes or receives a TCP or UDP connection that the configuration includes",
  },
  "windows/dns_query/": {
    heading: "DNS queries",
    url: `${SYSMON}22-dnsevent-dns-query`,
    when: "Sysmon event 22: a process runs a DNS query, whether it succeeds, fails or is answered from cache",
  },
  "windows/image_load/": {
    heading: "Image loads",
    url: `${SYSMON}7-image-loaded`,
    when: "Sysmon event 7: a process loads a module, such as a DLL, that the configuration includes",
  },
  "windows/driver_load/": {
    heading: "Driver loads",
    url: `${SYSMON}6-driver-loaded`,
    when: "Sysmon event 6: Windows loads a driver that no `DriverLoad` exclusion matches",
  },
  "windows/file_event/": {
    heading: "File creation",
    url: `${SYSMON}11-filecreate`,
    when: "Sysmon event 11: a process creates a file or overwrites an existing one, in a path the configuration includes",
  },
  "windows/file_rename/": {
    heading: "File renames",
    url: "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table",
    when: "A process renames a file on a host whose EDR records renames, because Sysmon has no file rename event",
  },
  "windows/registry_set/": {
    heading: "Registry values",
    url: `${SYSMON}13-registryevent-value-set`,
    when: "Sysmon event 13: a process sets a registry value under a path the configuration includes",
  },
  "windows/pipe_created/": {
    heading: "Named pipes",
    url: `${SYSMON}17-pipeevent-pipe-created`,
    when: "Sysmon event 17 when a process creates a named pipe, and event 18 when a client connects to one",
  },
  "windows/wmi_event/": {
    heading: "WMI subscriptions",
    url: `${SYSMON}19-wmievent-wmieventfilter-activity-detected`,
    when: "Sysmon events 19, 20 and 21: a WMI event filter, a consumer, or the binding between them is registered",
  },
};

export const LOG_SECTIONS: Record<string, Section> = {
  ...REFERENCES,
  ...Object.fromEntries(
    Object.entries(PAGES).flatMap(([page, sections]) =>
      Object.entries(sections).map(([key, heading]) => [key, { page, heading, url: `/docs/${page}#${slugify(heading)}` }]),
    ),
  ),
};
// A rule with a category and no product reads the same event on Linux and macOS
LOG_SECTIONS["/process_creation/"] = LOG_SECTIONS["linux/process_creation/"];

// SigmaHQ's catch-all for every registry event
LOG_SECTIONS["windows/registry_event/"] = LOG_SECTIONS["windows/registry_set/"];

/** The link for a log, to the handbook or to Microsoft's reference, or undefined when nothing covers it */
export function logSection(key: string): string | undefined {
  return LOG_SECTIONS[key]?.url;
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

/** The pages on the logs a rule reads. A link starting with https is Microsoft's */
export function logSections(rule: { logsource?: unknown; detection?: unknown }): { label: string; url: string }[] {
  return logKeys(rule).flatMap((key) => (LOG_SECTIONS[key] ? { label: LOG_SECTIONS[key].heading, url: LOG_SECTIONS[key].url } : []));
}
