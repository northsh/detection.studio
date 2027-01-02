/**
 * The platforms each docs page applies to, shown as logos in the page header.
 *
 * A page applies to a platform when a team on it would use the page: the logs
 * its rules read reach that platform, and the platform can run the logic. The
 * page's live blocks convert to the same platforms unless a fence names its own
 * targets (liveTargets.ts). A Sigma modifier such as windash is expanded before
 * any backend runs, so it applies wherever the logs it reads are stored.
 *
 * The rules behind the groups below:
 * - Defender, CrowdStrike and SentinelOne store their own sensor telemetry in a
 *   schema the vendor fixes. Pages on field mapping, collection and source health
 *   don't apply to them, and neither do logs their sensors don't collect: the
 *   domain controller's Security log, CloudTrail, Okta, auditd and syslog.
 * - Defender also holds Entra ID sign-ins and Microsoft 365 activity, so the
 *   Entra and Microsoft 365 pages apply to it.
 * - Loki holds Linux, Kubernetes and application logs. Windows endpoint telemetry
 *   rarely goes there.
 * - SQLite is for hunting through exported logs, so pages on scheduling,
 *   deployment and alert routing don't apply to it.
 * - Cloudflare is an edge firewall, so only web request pages apply to it.
 *
 * Guides in the Platforms section show no logos. `null` marks a page that is
 * about no platform in particular, such as the Studio manual.
 */

/** Kept as short unions: the two Bun formatters in use wrap a long one differently */
type SiemId = "splunk" | "elastic" | "sentinel" | "secops" | "datalake";
type EdrId = "defender" | "crowdstrike" | "sentinelone";
type OtherId = "loki" | "sqlite" | "cloudflare";
export type PlatformId = SiemId | EdrId | OtherId;

export interface PageApplies {
  /** "all" is every SIEM (every platform but Cloudflare) */
  platforms: PlatformId[] | "all";
  /** One line on why, shown as the tooltip */
  why: string;
}

/** Search and storage platforms that hold any log you send them */
const SIEM: PlatformId[] = ["splunk", "elastic", "sentinel", "secops", "datalake"];
const EDR: PlatformId[] = ["defender", "crowdstrike", "sentinelone"];
/** What "all" stands for, in the order the header and the live blocks list them */
export const ALL_PLATFORMS: PlatformId[] = ["splunk", "elastic", "sentinel", "defender", "secops", "crowdstrike", "sentinelone", "loki", "datalake", "sqlite"];

const all = (why: string): PageApplies => ({ platforms: "all", why });
const only = (platforms: PlatformId[], why: string): PageApplies => ({ platforms: ALL_PLATFORMS.filter((id) => platforms.includes(id)), why });

/** Windows process, file, registry and network events, from Sysmon or an EDR sensor */
const windows = (why: string) => only([...SIEM, ...EDR, "sqlite"], why);
/** Windows event logs that EDR sensors don't collect, such as a domain controller's Security log */
const windowsLog = (why: string) => only([...SIEM, "sqlite"], why);
/** AWS CloudTrail, which goes to a SIEM or a data lake */
const cloudTrail = (why: string) => only([...SIEM, "sqlite"], why);
/** Entra ID and Microsoft 365 logs, which Defender holds too */
const entra = (why: string) => only(["splunk", "elastic", "sentinel", "defender", "secops", "datalake"], why);
/** Logs a team collects and maps itself: syslog, auditd, SaaS and Kubernetes audit logs */
const collected = (why: string) => only([...SIEM, "loki"], why);
/** Pages about schema, collection and source health, which the EDR vendor owns on its own platform */
const mapped = (why: string) => only([...SIEM, "loki", "sqlite"], why);
/** Pages about scheduled rules and the alerts they raise */
const scheduled = (why: string) => only([...SIEM, ...EDR, "loki"], why);

export const PAGE_PLATFORMS: Record<string, PageApplies | null> = {
  // Getting started
  "": null,
  methodology: all("Testing discipline for rules on any platform"),
  studio: null,
  "first-detection": cloudTrail("A CloudTrail rule, and CloudTrail goes to a SIEM or a data lake"),
  changelog: null,

  // The Basics
  "deeper/windash": windows("pySigma expands the modifier before any backend, so it reaches every platform that stores Windows command lines"),
  "deeper/encoded": all("A Sigma modifier, expanded before any backend runs"),
  "command-line-matching": all("Command lines from any operating system, in any platform that stores them"),
  "executable-identity": windows("Names, paths, version resources and signatures of Windows executables"),
  "process-relationships": all("Parent and child process fields, which every endpoint source records"),
  "field-availability": all("How each engine treats a missing, empty or unmapped field"),
  filtering: all("Sigma filter files, applied before any backend runs"),
  testing: all("Test events next to the rule, checked before conversion"),

  // Digging deeper
  behaviour: all("Rule design against the Pyramid of Pain, on any platform"),
  thresholds: all("Counts, sums and ratios per entity, by Sigma correlation or by hand"),
  baselining: all("Stack counts and filters, which any platform can run"),
  correlation: all("Counting per entity and window, which every platform can do, by Sigma correlation or by hand"),
  enrichment: all("Joining asset, identity and indicator data to a match, by lookup or join on any platform"),
  "sign-in-locations": all("Sign-ins per session, distance and first use, by Sigma correlation or by hand"),
  time: scheduled("Time fields and look-back windows of scheduled rules"),
  resilience: all("Controls next to rules, whatever the platform"),

  // Detection engineering
  coverage: all("Coverage of techniques, logs and rules, whatever the platform"),
  "coverage/scoping": all("Scoping ATT&CK to your estate, before any platform choice"),
  "coverage/telemetry": mapped("Collecting Windows, syslog, API and cloud logs, which an EDR vendor's sensor does for you on its own platform"),
  "coverage/log-costs": mapped("Choosing what to index and filter in a SIEM you pay for, where an EDR vendor decides what its sensor keeps"),
  "coverage/effectiveness": all("Evidence states for a detection on any platform"),
  "data-quality/field-mapping": mapped(
    "Mapping fields to a schema you control. Defender, CrowdStrike and SentinelOne fix theirs, and their built-in pipelines map to it",
  ),
  "data-quality/validation": mapped("Source arrival and schema drift in pipelines you run"),
  "detection-as-code": scheduled("Rules in Git, deployed to a platform that schedules them"),
  "detection-as-code/rule-packs": all("SigmaHQ packages, which convert for every platform"),
  "detection-as-code/testing": all("Test layers from validation to conversion, for any platform"),
  "detection-as-code/deployment": scheduled("Checking that the deployed rule runs and alerts"),
  health: scheduled("Canary rules and alert volume on a platform that alerts"),
  scoring: scheduled("Scoring and routing alerts"),

  // Labs
  labs: null,
  "labs/kubernetes": null,
  "labs/results": null,
  "labs/tests": null,
  "labs/decision-models": null,
  "labs/log-order": mapped("Choosing what Windows, Linux and macOS log, which an EDR vendor's sensor decides for you on its own platform"),
  "labs/sysmon": windowsLog("Sysmon events, which a SIEM collects and an EDR sensor replaces with its own"),
  "labs/auditd": collected("auditd records, which a team collects and maps itself"),
  "labs/kubernetes-sensors": collected("Kubernetes audit logs and cluster sensors, which a team collects itself"),
  "labs/blind-spots": mapped("What Windows and Linux logs leave out before a SIEM receives them"),
  "labs/engines": only(["elastic"], "ES|QL, EQL and Lucene, the query languages of Elasticsearch"),

  // Initial access
  "deeper/office-child-processes": windows("Windows process events"),
  "deeper/iso-lnk-delivery": windows("Windows process and file events"),
  "deeper/clickfix": windows("Windows process and registry events, and macOS process events"),
  "deeper/install-scripts": all("Process events from macOS, Linux and Windows"),

  // Execution
  "deeper/lolbin-downloads": windows("Process events from Windows, Linux and macOS, and Windows network events"),
  "deeper/obfuscation": windows("Windows command lines"),
  "deeper/renamed": windows("The original file name in Windows process events"),
  "deeper/masquerading": windows("Windows process paths and parents, and Linux command lines"),
  "deeper/lineage": all("Process events from Linux and Windows servers"),
  "deeper/dll-sideloading": windows("Windows image load and file events"),

  // Persistence and lateral movement
  "deeper/run-keys": windows("Windows registry events"),
  "deeper/com-hijacking": windows("Windows registry events"),
  "deeper/scheduled-tasks": windows("Event 4698, which EDR sensors record as their own task events"),
  "deeper/bits-jobs": windows("Windows process events, and the BITS client event log, which EDR sensors don't collect"),
  "deeper/wmi-subscriptions": windows("WMI subscription events from Sysmon or an EDR sensor"),
  "deeper/remote-services": windows("Service installs on the target host"),
  "deeper/wmi-execution": windows("Windows process events on both hosts"),
  "deeper/pass-the-hash": windows("Windows logon events of type 9"),
  "deeper/rdp-tunnelling": windows("Windows logon and process events"),
  "deeper/named-pipes": windows("Named pipe events from Sysmon or an EDR sensor"),

  // Privilege escalation
  "deeper/uac-bypass": windows("Windows registry and process events"),
  "deeper/accessibility-features": windows("Windows registry and process events"),

  // Credential access
  "deeper/spraying": all("Failed Windows logons and sshd logs"),
  "deeper/kerberoasting": windowsLog("Event 4769 on domain controllers, which EDR sensors don't collect"),
  "deeper/asrep-roasting": windowsLog("Event 4768 on domain controllers"),
  "deeper/dcsync": windowsLog("Event 4662 on domain controllers"),
  "deeper/hive-dumps": windows("Windows process and file events"),
  "deeper/ntds": windows("Process and file events on domain controllers"),
  "deeper/honeytokens": windowsLog("Windows Security log and CloudTrail events"),
  "deeper/secrets-sweeps": collected("auditd file reads, which EDR sensors don't record"),
  "deeper/metadata-credentials": all("Linux process and web server events"),
  "deeper/ldap-recon": windows("Windows process and LDAP client events"),
  "deeper/adcs-abuse": windowsLog("Certificate services and Kerberos events on Windows servers"),
  "deeper/shadow-credentials": windowsLog("Directory change and Kerberos events on domain controllers"),
  "deeper/coercion": windowsLog("RPC and logon events on domain controllers"),

  // Evasion and impact
  "deeper/log-tampering": all("Windows event logs, Linux journal and auditd records, and macOS command lines"),
  "deeper/time-tampering": all("Windows time change events, Linux auditd and journal records, and command lines"),
  "deeper/ntp-hijacking": windows("Windows registry and process events"),
  "deeper/silent-hosts": all("Firewall and log agent changes on Windows and Linux, and source health in a pipeline you run"),
  "deeper/edr-silencing": windows("Windows firewall changes and command lines"),
  "deeper/defender-tampering": windows("Windows Defender events, and command lines from Windows, Linux and macOS"),
  "deeper/byovd": windows("Windows driver load events"),
  "deeper/shadow-copies": windows("Windows process events"),

  // Network and cloud
  "deeper/egress": windows("Windows network connection events"),
  "deeper/dns-tunnelling": windows("Windows DNS query events"),
  "deeper/identity-grouping": cloudTrail("CloudTrail API calls"),
  "deeper/cloudtrail-stopped": cloudTrail("CloudTrail and GuardDuty events"),
  "deeper/kubernetes-exec": collected("Kubernetes audit logs"),

  // Identity and SaaS
  "deeper/iam-persistence": cloudTrail("CloudTrail IAM events"),
  "deeper/mfa-fatigue": collected("The Okta System Log"),
  "deeper/saas-hunting": collected("Okta and other SaaS audit logs"),
  "deeper/oauth-consent": entra("Entra ID audit logs, which Defender holds too"),
  "deeper/snowflake-logins": mapped("Snowflake's login history, polled into a SIEM or exported for hunting"),
  "deeper/device-code-phishing": entra("Entra ID sign-in and audit logs"),
  "deeper/inbox-rules": entra("Microsoft 365 audit logs, which Defender holds too"),
  "deeper/golden-saml": entra("AD FS and Entra ID events, which Defender for Identity covers too"),

  // Linux and containers
  "deeper/cron-persistence": all("Linux process and file events, from auditd or an EDR sensor"),
  "deeper/ssh-keys": all("Linux file events, from auditd or an EDR sensor"),
  "deeper/reverse-shells": all("Linux process and network events"),
  "deeper/ld-preload": all("Linux file and process events"),
  "deeper/container-escape": all("Linux process events on container hosts"),

  // macOS
  "deeper/macos-password-prompts": all("macOS process events"),
  "deeper/launch-agents": all("macOS file and process events"),

  // Agent-driven intrusions
  "deeper/machine-speed": all("Linux process events and their timing"),
  "deeper/agent-banners": all("Linux command lines"),
  "deeper/hallucinations": collected("Windows Security log and database logs"),

  // Advanced tradecraft
  advanced: all("Nation-state tradecraft across endpoint, identity and cloud logs"),
  "advanced/volt-typhoon": windows("Windows process events on domain controllers"),
  "advanced/midnight-blizzard": entra("Entra ID and Microsoft 365 logs"),
  "advanced/delegation-abuse": windowsLog("Directory change and Kerberos events on domain controllers"),
  "advanced/sccm-abuse": windows("Windows process, PowerShell and logon events"),
  "advanced/esxi-ransomware": collected("vCenter and ESXi syslog"),
  "advanced/ntsvcs-lateral-movement": windows("Windows service, pipe and process events"),
};
