var e=`---
icon: secops
title: Google SecOps
description: Convert Sigma to UDM search and YARA-L 2.0 rules, check what the UDM pipeline refuses, and deploy with Google's Content Manager.
badges: ["windows / process_creation", "YARA-L"]
---

> [!TIP] Do this
> Convert with the \`secops_udm\` pipeline in the [Studio](/), and export the \`yara_l\` format for deployment. Give every rule an \`id\`. Before you push the rules with Content Manager from CI, run each one once in UDM search and look for an event it must not match.

Google Security Operations, which many people still call Chronicle, normalises every log you ingest into the Unified Data Model (UDM). A process start from Sysmon, Defender or CrowdStrike then ends up as a \`PROCESS_LAUNCH\` event with the same \`target.process.command_line\` field. It's one of the easier platforms for portable detections, as you map Sigma to one schema instead of one per log source.

The [SecOps backend](https://github.com/AttackIQ/pySigma-backend-secops) gives you two output formats, and the default writes a UDM search query for the search bar. The \`yara_l\` format wraps the same logic in a YARA-L 2.0 rule for the detection engine. The \`secops_udm\` [pipeline](/docs/data-quality/field-mapping) maps your Sysmon-style Sigma fields to UDM paths and adds the \`metadata.event_type\` that matches the rule's log source.

## Converting to UDM

Below is SigmaHQ's [whoami /all rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml), and its first tab uses the UDM pipeline and the second uses none.

\`\`\`sigma live targets="secops@secops_udm,secops" [Whoami /all]
title: Whoami all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_*
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An intruder enumerates its token after landing", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A copy renamed to svc.exe still carries its original name", "Image": "C:\\\\Users\\\\Public\\\\svc.exe", "OriginalFileName": "whoami.exe", "CommandLine": "svc.exe -all"},
  {"_expect": false, "_note": "A helpdesk technician checks a laptop's network settings", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe", "OriginalFileName": "ipconfig.exe", "CommandLine": "ipconfig /all"}
]
\`\`\`

With the pipeline, \`Image\` becomes \`target.process.file.full_path\`, \`OriginalFileName\` becomes \`target.process.file.names\`, and your query starts with \`metadata.event_type = "PROCESS_LAUNCH"\`. Each \`endswith\` turns into a regex anchored with \`$\`, and \`nocase\` keeps the match case-insensitive as Sigma expects. The \`windash\` dashes share one regex.

Without the pipeline, your query searches for \`Image\` and \`CommandLine\`, which aren't UDM fields. The Studio shows that query so you can compare the two, but it can't match anything.

## Filters in the UDM query

A Sigma filter turns into \`!=\` checks. When the filter names two fields, it excludes an event only if both of them match, so in the query you'll find the two checks joined with \`OR\` instead of the \`AND\` you might expect.

\`\`\`sigma live targets="secops@secops_udm" focus="10-13" [Whoami /all, inventory agent excluded]
title: Whoami all outside the inventory agent
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\whoami.exe'
    CommandLine|contains|windash: ' -all'
  filter_main_inventory:
    ParentImage: 'C:\\Program Files\\Contoso Inventory\\agent.exe'
    User: 'svc_inventory'
  condition: selection and not filter_main_inventory
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An intruder lists the privileges of the account they took over", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "alice"},
  {"_expect": false, "_note": "The inventory agent, under its own account", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all", "ParentImage": "C:\\\\Program Files\\\\Contoso Inventory\\\\agent.exe", "User": "svc_inventory"},
  {"_expect": true, "_note": "The agent's path under another account", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami -all", "ParentImage": "C:\\\\Program Files\\\\Contoso Inventory\\\\agent.exe", "User": "alice"}
]
\`\`\`

> [!WARNING] sigma-cli writes these filters the wrong way round
> The query above comes from this site's converter, which corrects the backend. In sigma-cli, version 1.0.0 of the SecOps backend drops the \`not\` from a filter with two fields, so the rule matches only the events you meant to exclude. It also turns \`endswith\` into a contains match when a rule lists several values, which makes \`\\cmd.exe\` match a folder of that name. Until a fixed version is out, convert in the [Studio](/).

## Twenty SigmaHQ rules

Twenty SigmaHQ rules were converted with backend 1.0.0 and the UDM pipeline. Fourteen converted and six were refused, because the pipeline checks every field against the UDM schema and stops on any field it can't place. You want that behaviour, since a refused rule fails your CI where an unmapped one would deploy and stay silent.

| Field the pipeline refused | Rule |
|---|---|
| \`SourceImage\` | \`create_remote_thread_win_susp_relevant_source_image\` |
| \`TargetImage\` | \`proc_access_win_lsass_memdump\` |
| \`ImageLoaded\` | \`image_load_side_load_wwlib\` |
| \`ScriptBlockText\` | \`posh_ps_potential_invoke_mimikatz\` |
| \`TicketOptions\` | \`win_security_susp_rc4_kerberos\` |
| \`eventSource\` | \`aws_iam_backdoor_users_keys\` |

The refusals follow the edges of UDM. Process access, image loads and PowerShell script blocks have no obvious home in the event types the pipeline knows. Kerberos ticket options are a Windows-specific detail that UDM does not model as a named field. CloudTrail is the odd one out, because UDM does cover it. The pipeline maps Windows field names only, so for cloud rules you'll need a page pipeline that maps \`eventSource\` and \`eventName\` to the UDM fields your CloudTrail parser fills. The UDM viewer shows them on any parsed event.

## Deploying YARA-L rules

The \`yara_l\` format gives you a complete rule. Here's the whoami rule, after adding an \`id\`, \`author\`, \`date\` and tags to the Sigma file. Fields you leave out are missing from the meta section too, so make those four mandatory in CI.

\`\`\`yaral [whoami_all.yaral]
rule whoami_all {
  meta:
    id = "c248c896-e412-4279-8c15-1c558067b6fa"
    title = "Whoami all"
    description = "Detects whoami.exe enumerating the current token, groups and privileges."
    author = "Detection Engineering"
    date = "2026-12-18"
    tags = "attack.discovery, attack.t1033"
    severity = "medium"
    falsepositives = "Administrators troubleshooting group membership"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    ($event1.target.process.file.full_path = /\\\\whoami\\.exe$/ nocase OR $event1.target.process.file.names = "whoami.exe" nocase) AND $event1.target.process.command_line = / -all| \\/all| –all| —all| ―all/ nocase

  condition:
    $event1
}
\`\`\`

Google publishes [Content Manager](https://github.com/chronicle/detection-rules/tree/main/tools/content_manager), a command-line tool for managing your rules as code. You keep one \`.yaral\` file per rule plus a \`rule_config.yaml\` that sets whether each rule is enabled, alerting or archived. \`rules verify-all\` checks every file against the SecOps API without creating anything, and \`rules update\` creates your new rules and new versions of changed ones.

1. Open your rules in the [Studio](/) and choose Google SecOps with the \`yara_l\` format.
2. Run Convert all rules, and download the .zip. It holds one \`.yaral\` file per rule, plus a README that lists any rule that failed.
3. Put the \`.yaral\` files in Content Manager's \`rules/\` folder and commit them. Your pipeline then checks and uploads them.

\`\`\`bash
python -m content_manager rules verify-all
python -m content_manager rules update
\`\`\`

Keep new rules at \`alerting: false\` in \`rule_config.yaml\` for their first week. Matches are recorded without a page. Switch alerting on once the [baseline](/docs/baselining#baselining-a-behaviour-rule) looks right.

Your [filter files](/docs/filtering) turn into \`!=\` conditions inside each YARA-L rule, so every change to an allowlist ships as a new rule version. SecOps [reference lists](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax) hold string, regex or CIDR values that a rule tests with an \`in\` statement, and Content Manager syncs them from Git like your rules. You're better off keeping a long allowlist, such as your admin jump hosts, in one list and writing the exclusion by hand once per rule. Google's English page caps a rule at 10 \`in\` statements, with at most five using regex and five using CIDR, and its translations disagree on the CIDR figure, so check the limit in your tenant first.

## References

- [pySigma SecOps backend](https://github.com/AttackIQ/pySigma-backend-secops)
- [Content Manager for Google SecOps](https://github.com/chronicle/detection-rules/tree/main/tools/content_manager)
- [Google SecOps detection rules](https://github.com/chronicle/detection-rules)
- [SigmaHQ: whoami /all execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml)
- [Google SecOps: Reference lists and data tables in YARA-L 2.0](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)
- [Google SecOps: Detection rules overview](https://docs.cloud.google.com/chronicle/docs/detection/default-rules)
`;export{e as default};
//# sourceMappingURL=secops-BqZ6Ds0R.js.map