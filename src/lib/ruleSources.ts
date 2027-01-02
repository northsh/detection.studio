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
  /** Folders with the rules, from the root of the repository */
  dirs: string[];
  /** Rules that pySigma refuses, so the Studio cannot convert them */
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
