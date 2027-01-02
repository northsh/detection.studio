/**
 * The other publishers in the rule browser, beside SigmaHQ and Labs.
 *
 * Each is read at one commit, so a change in somebody else's repository cannot
 * reach the site unread. To update one, change `ref`, read what changed, and
 * check with pySigma which rules still go in `skip`.
 */
export interface RuleSource {
  id: string;
  name: string;
  repo: string;
  ref: string;
  license: string;
  /** The licence's file at the repository root, `LICENSE` when unset */
  licenseFile?: string;
  /** Folders with the rules, from the root of the repository */
  dirs: string[];
  /** Folders under `dirs` that hold no published rules */
  exclude?: string[];
  /** Rules that pySigma or the YAML reader refuses, so the Studio cannot use them */
  skip?: string[];
}

export const RULE_SOURCES: RuleSource[] = [
  {
    id: "threatdefence",
    name: "ThreatDefence",
    repo: "ThreatDefence/agentic-attack-detections",
    ref: "41c75f4ec09af0c175f1f1d879c3dff3ae0a30da",
    license: "MIT",
    // generated/ repeats every rule, and retired/ holds those they withdrew
    dirs: ["behaviors", "frameworks", "general"],
  },
  {
    id: "rustinel",
    name: "Rustinel",
    repo: "Karib0u/rustinel-rules",
    ref: "f45bdf725607eaa1c1c8ce446572ff888d2897b7",
    license: "DRL 1.1",
    dirs: ["rules/sigma"],
    skip: [
      "rules/sigma/linux/proc_creation_lnx_hunting_batched_discovery.yml",
      "rules/sigma/linux/proc_creation_lnx_setcap_dangerous_grant.yml",
      "rules/sigma/macos/proc_creation_macos_screen_capture.yml",
      "rules/sigma/macos/proc_creation_macos_scripted_clipboard_read.yml",
      "rules/sigma/windows/proc_creation_win_certutil_decode.yml",
      "rules/sigma/windows/proc_creation_win_named_pipe_echo.yml",
      "rules/sigma/windows/proc_creation_win_tunneling_tools.yml",
      "rules/sigma/windows/ps_script_win_credential_tool_markers.yml",
    ],
  },
  {
    id: "nebulock",
    name: "Nebulock",
    repo: "Nebulock-Inc/macos-coresigma",
    ref: "0ac1f7f9803be734ad0e17150f786bd70e967ea5",
    license: "MIT",
    dirs: ["rules"],
  },
  {
    id: "1password",
    name: "1Password",
    repo: "1Password/1password-secops-detections",
    ref: "cbf0fa52d17ea0bbcf9730b5424d8bf631a75b7b",
    license: "MIT or Apache 2.0",
    dirs: ["epm/detections", "epm/hunting"],
  },
  {
    id: "huntress",
    name: "Huntress",
    repo: "huntresslabs/threat-intel",
    ref: "26d6787bc08e430548d4a60cf22d23440989c714",
    license: "MIT",
    dirs: ["."],
    skip: [
      "2022/2022-12/29-OWASSRF/detections/sigma/pwsh-spawned-from-w3wp.yml",
      "2023/2023-11/suspicious_child_process_from_activemq.yml",
      "2025/2025-05/Advanced_Critical_Marketing_Research_Intrusion/windows_susp_mail_exchanger_enumeration_with_shortened_query_paramter_via_nslookup.yml",
      "2025/2025-05/defendnot/sigma/win_security_defendnot_defender_state_correlation.yml",
      "2025/2025-05/defendnot/sigma/win_security_modifiy_security_center_registry_key.yml",
      "2025/2025-10/WSUS_RCE_CVE-2025-59287/susp_wsusservice_child.yml",
      "2026/2026-01/vm_escape/sigma/proc_creation_win_kdu_driver_tool_execution.yml",
    ],
  },
  {
    id: "suzaku",
    name: "Suzaku",
    repo: "Yamato-Security/suzaku-rules",
    ref: "70893751f2de7ef40b8b0bee85124ff879259cb1",
    license: "DRL 1.1",
    // sigma/ copies SigmaHQ's rules daily, and suzaku/ holds Yamato Security's own
    dirs: ["suzaku"],
    skip: [
      "suzaku/aws/cloudtrail/aws_cloudtrail_iam_persistence_chain.yml",
      "suzaku/aws/cloudtrail/aws_cloudtrail_many_access_denied.yml",
      "suzaku/aws/cloudtrail/aws_cloudtrail_many_failed_logins.yml",
      "suzaku/aws/cloudtrail/aws_cloudtrail_many_recon_events.yml",
      "suzaku/aws/cloudtrail/aws_cloudtrail_s3_enum_after_getcalleridentity.yml",
      "suzaku/gws/calendar/gws_calendar_mass_invite.yml",
      "suzaku/gws/login/gws_login_many_source_ips.yml",
    ],
  },
  {
    id: "cyberthreatnet",
    name: "Cyber-Threat.net",
    repo: "CyberThreatNet/hunt-lab",
    ref: "07be9bca0ad2bcd22089bdb1cb3150f17d72f112",
    license: "DRL 1.1",
    // The rules carry DRL 1.1; LICENSE covers the queries and docs
    licenseFile: "LICENSE-DRL",
    dirs: ["hunts"],
    skip: [
      "hunts/2026/2026-12-16-f5-ai-guardrails-ssrf-cve-2026-144435/rule-f5-ai-config-change-private-url.yml",
      "hunts/2026/2026-12-16-geoserver-wfs-injection-cve-2026-120705/rule-geoserver-wfs-stored-query-created.yml",
    ],
  },
  {
    id: "hatchepsoute",
    name: "Hatchepsoute",
    repo: "Hatchepsoute/sigma-rules",
    ref: "a0e04d88249f410f7049cc7d0743031aedc8e384",
    license: "Apache 2.0",
    dirs: ["."],
    exclude: ["CVE-2025-62550_AzurMonitorAgent/playbook"],
    skip: [
      "CVE-2025-26633_Windows_MMC_MSC_Bypass/rules/proc_creation_win_mmc_msc_lolbin_payload_cve_2025_26633_strict.yml",
      "CVE-2025-37164_HPE_OneView/rules/web_hpe_oneview_cve_2025_37164_id_pools_rce_broad.yml",
      "CVE-2026-39113_SQLite_SQLAR/rules/linux_sqlite_sqlar_crash_correlation_cve_2026_39113_strict.yml",
    ],
  },
  {
    id: "ai-dfir-toolkit",
    name: "AI DFIR Toolkit",
    repo: "depalmar/ai-dfir-toolkit",
    ref: "c48e9aa0dc0eec9b9d7a89f5ab2ab833fff9cfbe",
    license: "Apache 2.0",
    dirs: [
      "01-llm-prompt-injection",
      "02-mcp-attacks",
      "03-model-supply-chain",
      "04-ai-infrastructure",
      "05-copilot-assistant-abuse",
      "06-rag-vector-db",
      "07-runtime-ai-malware",
      "08-agentic-orchestration",
      "09-agent-memory-forensics",
      "artifacts/detections/sigma",
    ],
  },
  {
    id: "auth0",
    name: "Auth0",
    repo: "auth0/auth0-customer-detections",
    ref: "5b3940da41120c9303cb4beae31526aa3e45862c",
    license: "Apache 2.0",
    dirs: ["detections"],
    skip: ["detections/client_with_overpermissive_granted_scopes.yml", "detections/liquidjs_xss_vulnerability.yml"],
  },
  {
    id: "ai-detection-engineering",
    name: "AI Detection Engineering",
    repo: "lsmithg12/ai-detection-engineering",
    ref: "0ea0c97f45a3e8b4bc61f5d96c36b13c3fa92f7c",
    license: "MIT",
    dirs: ["detections"],
    skip: ["detections/discovery/t1016_001.yml"],
  },
  {
    id: "ecop",
    name: "ECOP Thailand",
    repo: "ecop-th/detection-rules",
    ref: "37668e36b99dcd1e296cfdfa751fcb80204f5737",
    license: "DRL 1.1",
    dirs: ["sigma", "emerging-threats"],
  },
  {
    id: "scythe",
    name: "Scythe",
    repo: "scythe-io/sigma-regression-testing",
    ref: "0447bbee48a70f681e9d4a7782da8c2d4b1aec51",
    license: "DRL 1.1",
    dirs: ["sigma_rules"],
    exclude: ["sigma_rules/unmapped_rules", "sigma_rules/unreviewed"],
    skip: ["sigma_rules/proc_creation_win_browser_credential_theft.yml"],
  },
  {
    id: "agentshield",
    name: "AgentShield",
    repo: "agentshield-ai/sigma-ai",
    ref: "549000820690bb212b4b3b5e2fde5e9f6f10c244",
    license: "Apache 2.0",
    dirs: ["rules"],
  },
  {
    id: "redteamraccoon",
    name: "RedTeamRaccoon",
    repo: "RedTeamRaccoon/ai-pentest-framework-indicators",
    ref: "9ecf6307d2a44c9472cc656450eea51e10ccf29f",
    license: "MIT",
    dirs: ["rules/sigma"],
  },
  {
    id: "beyondtrust",
    name: "BeyondTrust",
    repo: "BeyondTrust/bedrock-keys-security",
    ref: "4a0213dddcc0f4ed914f9a002bd378baf46b23a8",
    license: "Apache 2.0",
    dirs: ["detections"],
  },
  {
    id: "pharns",
    name: "Pharns",
    repo: "Pharns/detection-rules",
    ref: "7881fa508396e2f51d20def07d8f1b2095eac756",
    license: "MIT",
    dirs: ["rules"],
  },
  {
    id: "bluehammerfix",
    name: "BlueHammerFix",
    repo: "technoherder/BlueHammerFix",
    ref: "c1f7fb4a375e6db4a578c8aad4f4a5bf067c2ffe",
    license: "MIT",
    dirs: ["detection_rules/sigma"],
  },
  {
    id: "pass-the-device",
    name: "Pass-the-Device",
    repo: "crypt0p3g/pass-the-device",
    ref: "31fab16aefcf875de5a487183cb5f2e765cc754d",
    license: "MIT",
    dirs: ["detections/rules"],
  },
];

export const sourceOf = (id?: string) => RULE_SOURCES.find((s) => s.id === id);

/** SigmaHQ's folders, and what each is for. `rules` comes first: the Inspector's facts line up with it */
export const SIGMAHQ_DIRS: Record<string, string> = {
  rules: "Detection",
  "rules-emerging-threats": "Emerging threats",
  "rules-threat-hunting": "Threat hunting",
  "rules-compliance": "Compliance",
};

type Listed = { path: string; source?: string };
const encoded = (path: string) => path.split("/").map(encodeURIComponent).join("/");
/** A listed path begins with its publisher's id, so that two repositories can hold the same path */
const inRepo = (rule: Listed) => encoded(rule.path.slice(rule.source!.length + 1));

export function publisher(rule: Listed): string {
  return rule.source === "labs" ? "Labs" : (sourceOf(rule.source)?.name ?? "SigmaHQ");
}
export const PUBLISHERS = ["SigmaHQ", "Labs", ...RULE_SOURCES.map((s) => s.name)];

export function purpose(rule: Listed): string {
  if (!rule.source) return SIGMAHQ_DIRS[rule.path.split("/")[0]] ?? "Detection";
  return rule.path.includes("/hunting/") ? "Threat hunting" : "Detection";
}

/** Where the text of a rule is. `base` is where this site is served from */
export function rawUrl(rule: Listed, base: string): string {
  if (rule.source === "labs") return `${base}${rule.path}`;
  const source = sourceOf(rule.source);
  return source ? `https://cdn.jsdelivr.net/gh/${source.repo}@${source.ref}/${inRepo(rule)}` : `https://cdn.jsdelivr.net/gh/SigmaHQ/sigma@master/${rule.path}`;
}
/** The rule in its publisher's repository, as it is there today. Only the text shown here is read at `ref` */
export function githubUrl(rule: Listed): string {
  if (rule.source === "labs") return `https://github.com/northsh/detection.studio/blob/main/public/${rule.path}`;
  const source = sourceOf(rule.source);
  return source ? `https://github.com/${source.repo}/blob/HEAD/${inRepo(rule)}` : `https://github.com/SigmaHQ/sigma/blob/master/${rule.path}`;
}
export function license(rule: Listed, base: string): { name: string; url: string } {
  if (rule.source === "labs") return { name: "MIT", url: `${base}labs-rules/LICENSE` };
  const source = sourceOf(rule.source);
  return source
    ? { name: source.license, url: `${base}rule-licenses/${source.id}.txt` }
    : { name: "DRL 1.1", url: "https://github.com/SigmaHQ/Detection-Rule-License" };
}
