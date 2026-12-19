var e=`---
icon: secops
title: Google SecOps
description: Convert Sigma to UDM search and YARA-L 2.0 rules, check what the UDM pipeline refuses, and deploy with Google's Content Manager.
badges: ["windows / process_creation", "YARA-L"]
---

> [!TIP] Do this
> Convert with \`secops@secops_udm\`, export the \`yara_l\` format for deployment, give every rule an \`id\`, and test each converted rule once in UDM search with an event it must not match. Push the rules with Content Manager from CI.

Google Security Operations, which most of us still call Chronicle, normalises every log you ingest into the Unified Data Model (UDM), so a process start from Sysmon, Defender or CrowdStrike all end up as a \`PROCESS_LAUNCH\` event with the same \`target.process.command_line\` field. You'll find it one of the easier platforms to write portable detections for, as you map Sigma to one schema instead of one per log source.

The [SecOps backend](https://github.com/AttackIQ/pySigma-backend-secops) gives you two output formats. The default writes a UDM search query you can paste into the search bar, and \`yara_l\` wraps the same logic in a YARA-L 2.0 rule for the detection engine. The \`secops_udm\` [pipeline](/docs/pipelines) maps your Sysmon-style Sigma fields to UDM paths and adds the \`metadata.event_type\` that matches the rule's log source.

## Converting to UDM

The rule below is SigmaHQ's [whoami /all rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml). Compare the first tab, which uses the UDM pipeline, with the second, which uses none.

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

With the pipeline, \`Image\` becomes \`target.process.file.full_path\`, \`OriginalFileName\` becomes \`target.process.file.names\`, and your query starts with \`metadata.event_type = "PROCESS_LAUNCH"\`. You'll see every string comparison turn into a regex with \`nocase\`, including \`endswith\`, which the backend anchors with \`$\`.

Without the pipeline, your query searches for \`Image\` and \`CommandLine\`, which aren't UDM fields. The backend marks itself as needing a pipeline, so sigma-cli won't convert without one, but if you use the Studio or a script that calls pySigma directly, you'll get the query anyway. Don't deploy a SecOps rule that has no \`metadata.event_type\` in it.

## Grouping in the windash values

Look at how the UDM query ends. The \`windash\` modifier expands \` -all\` into five values, one per dash character, and the backend writes them as a chain of \`OR\` after the \`AND\`, with no brackets around the chain. The backend's source declares that \`OR\` binds tighter than \`AND\` in UDM search, which makes your query correct. Google's syntax reference wasn't reachable from here to confirm that, and if the precedence runs the usual way, this query matches every process with \` /all\` in its command line.

You check it with the third test event. Run the converted query in UDM search over a day of your data, and if \`ipconfig /all\` appears in the results, SecOps is reading the chain the usual way. Before reading on, try to change the rule so that its query means the same thing whichever way the precedence goes.

You fix it by collapsing the five values into one condition, so there's no chain to group. A single \`re\` modifier with a character class covers the same five dashes, and \`|i\` keeps it case-insensitive.

\`\`\`sigma live targets="secops@secops_udm" focus="9-10" [Whoami /all, one condition]
title: Whoami all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|re|i: ' [-/–—―]all'
  condition: all of selection_*
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An intruder enumerates its token after landing", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "An en dash slipped in to dodge a plain string match", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami –all"},
  {"_expect": false, "_note": "A helpdesk technician checks a laptop's network settings", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe", "OriginalFileName": "ipconfig.exe", "CommandLine": "ipconfig /all"}
]
\`\`\`

If you rewrite every SigmaHQ rule this way, you're wasting your time. The chain only appears where a selection mixes an \`AND\` with a list of values, so you can \`grep\` the converted output for \`nocase OR\` after a closing bracket and rewrite only the rules it finds.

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

The refusals follow the edges of UDM. Process access, image loads and PowerShell script blocks have no obvious home in the event types the pipeline knows, and Kerberos ticket options are a Windows-specific detail that UDM does not model as a named field. CloudTrail is the odd one out, because UDM does cover it. The pipeline maps Windows field names only, so for cloud rules you'll need a page pipeline that maps \`eventSource\` and \`eventName\` to the UDM fields your CloudTrail parser fills. You can read those from any parsed event in the UDM viewer.

## Deploying YARA-L rules

The \`yara_l\` format gives you a complete rule. Here's the whoami rule converted with sigma-cli, after adding an \`id\`, \`author\`, \`date\` and tags to the Sigma file. If you leave them out, the backend writes \`id = "None"\` and \`author = "None"\` into the meta section, so you should make those fields mandatory in CI.

\`\`\`txt [whoami_all.yaral]
rule whoami_all {
  meta:
    id = "c248c896-e412-4279-8c15-1c558067b6fa"
    title = "Whoami all"
    description = "Detects whoami.exe enumerating the current token, groups and privileges."
    author = "Detection Engineering"
    reference = ""
    date = "2026-12-18"
    tags = "attack.discovery, attack.t1033"
    severity = "medium"
    falsepositives = "Administrators troubleshooting group membership"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    ($event1.target.process.file.full_path = /\\\\whoami\\.exe$/ nocase OR $event1.target.process.file.names = "whoami.exe" nocase) AND $event1.target.process.command_line = / -all/ nocase OR $event1.target.process.command_line = / \\/all/ nocase OR $event1.target.process.command_line = / –all/ nocase OR $event1.target.process.command_line = / —all/ nocase OR $event1.target.process.command_line = / ―all/ nocase

  conditions:
    $event1
}
\`\`\`

Google publishes [Content Manager](https://github.com/chronicle/detection-rules/tree/main/tools/content_manager), a command-line tool for managing your rules as code. You keep one \`.yaral\` file per rule plus a \`rule_config.yaml\` that sets whether each rule is enabled, alerting or archived. \`rules verify-all\` checks every file against the SecOps API without creating anything, and \`rules update\` creates your new rules and new versions of changed ones.

\`\`\`bash
uvx --from sigma-cli --with pysigma-backend-secops==1.0.0 \\
  sigma convert -t secops -p secops_udm -f yara_l rules/ > converted.yaral
python -m content_manager rules verify-all
python -m content_manager rules update
\`\`\`

The backend writes every rule into one stream, so you'll need a short script that splits it on \`rule \` into one file per rule before Content Manager can read them. It's best to keep new rules at \`alerting: false\` in \`rule_config.yaml\` for their first week, so the detection engine records matches without paging your on-call analyst, and switch alerting on once the [baseline](/docs/principles/behaviour#baselining-a-behaviour-rule) looks right.

Your [filter files](/docs/pipelines/filters) turn into chains of \`nocase\` regexes inside each YARA-L rule, so every change to an allowlist ships as a new rule version. SecOps [reference lists](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax) hold string, regex or CIDR values that a rule tests with an \`in\` statement, and Content Manager syncs them from Git like your rules. You're better off keeping a long allowlist, such as your admin jump hosts, in one list and writing the exclusion by hand once per rule. Google's English page caps a rule at 10 \`in\` statements, with at most five using regex and five using CIDR, and its translations disagree on the CIDR figure, so check the limit in your tenant first.

## References

- [pySigma SecOps backend](https://github.com/AttackIQ/pySigma-backend-secops)
- [Content Manager for Google SecOps](https://github.com/chronicle/detection-rules/tree/main/tools/content_manager)
- [Google SecOps detection rules](https://github.com/chronicle/detection-rules)
- [SigmaHQ: whoami /all execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_whoami_all_execution.yml)
- [Google SecOps: Reference lists and data tables in YARA-L 2.0](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)
- [Google SecOps: Detection rules overview](https://docs.cloud.google.com/chronicle/docs/detection/default-rules)
`;export{e as default};
//# sourceMappingURL=secops-BfuUqhT6.js.map