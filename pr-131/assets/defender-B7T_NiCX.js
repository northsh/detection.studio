var e=`---
icon: defender
title: Microsoft Defender
description: Convert rules to Advanced Hunting KQL, avoid the column traps, and promote them to custom detections.
badges: ["windows / process_creation", "windows / security", "DeviceProcessEvents"]
---

Microsoft Defender XDR keeps endpoint, identity and email telemetry in [Advanced Hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview), where you query it with KQL (Kusto Query Language). Sigma rules convert with the [Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto) and the \`microsoft_xdr\` [pipeline](/docs/data-quality/field-mapping), but Defender's tables were designed by Microsoft rather than mirrored from Windows event logs, so some converted rules run without an error while asking the wrong question. This page follows the order you hit those problems: how a row is laid out, what the pipeline drops or refuses, and how a hunt becomes a scheduled custom detection.

> [!TIP] Page summary
> - Convert with \`sigma convert -t kusto -p microsoft_xdr rules/\`.
> - Before you deploy, check every Security log rule for a dropped \`EventID\` and every \`cidr\` rule for IPv6 ranges.
> - Run each query over 30 days in Advanced Hunting, then promote it with \`Timestamp\`, \`DeviceId\` and \`ReportId\` in the output.

## Two processes per row

Every row in \`DeviceProcessEvents\` names two processes. \`FileName\`, \`FolderPath\` and the \`Process*\` columns describe the new process, and the \`InitiatingProcess*\` columns describe its parent. Other tables have only the \`InitiatingProcess*\` columns, and there they mean the actor: the process that opened the connection or wrote the file.

| Sigma field | \`DeviceProcessEvents\` | \`DeviceNetworkEvents\` | \`DeviceFileEvents\` |
|---|---|---|---|
| \`Image\` | \`FolderPath\` | \`InitiatingProcessFolderPath\` | \`InitiatingProcessFolderPath\` |
| \`ParentImage\` | \`InitiatingProcessFolderPath\` | Not mapped | Not mapped |
| \`User\` | \`AccountName\` | \`InitiatingProcessAccountName\` | \`RequestAccountName\` |

For process rules, Defender and Sentinel's \`SecurityEvent\` table name the same fields differently:

| Sigma | Defender XDR | Sentinel \`SecurityEvent\` |
|---|---|---|
| \`Image\` | \`FolderPath\` | \`NewProcessName\` |
| \`CommandLine\` | \`ProcessCommandLine\` | \`CommandLine\` |
| \`OriginalFileName\` | \`ProcessVersionInfoOriginalFileName\` | Not available. The pipeline refuses the rule. |
| \`ParentImage\` | \`InitiatingProcessFolderPath\` | \`ParentProcessName\` |

In \`DeviceFileEvents\`, [\`RequestAccountName\`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents) holds the account that started the activity remotely, so if you write a file rule on a local user, it compares against the wrong column. [Sentinel](/docs/sentinel) uses the same KQL with other tables and pipelines.

The trap bites hardest when you write a rule while looking at a process tree in the portal, because the tree shows parent and child together and the row does not. Before reading on, try to fix the rule below so that both Follina launches match. Its author described the attack as "Word runs msdt with the Follina parameters", so you'll want to read which column each condition reads.

\`\`\`sigma live tutorial targets="kusto@microsoft_xdr" focus="6-10" [Exercise]
title: Follina from Word
logsource:
  product: windows
  category: process_creation
detection:
  word:
    Image|endswith: '\\WINWORD.EXE'
  follina:
    CommandLine|contains: 'IT_BrowseForFile='
  condition: word and follina
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Word launches msdt with a Follina style path traversal payload", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \\"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\\"", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE"},
  {"_expect": true, "_note": "The Windows script host launches msdt with the same Follina payload", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \\"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\\"", "ParentImage": "C:\\\\Windows\\\\System32\\\\wscript.exe"},
  {"_expect": false, "_note": "A user opens an invoice document in Word from Explorer", "Image": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "OriginalFileName": "WinWord.exe", "CommandLine": "\\"WINWORD.EXE\\" /n \\"C:\\\\Users\\\\alice\\\\Documents\\\\invoice.docx\\"", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "A user starts the network troubleshooter from Explorer", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe -id NetworkDiagnosticsWeb", "ParentImage": "C:\\\\Windows\\\\explorer.exe"}
]
\`\`\`

> [!SUCCESS]- Show the answer
> Both conditions test the row's own process, \`FolderPath\` and \`ProcessCommandLine\`. Word's command line does not hold the payload, and msdt's row has msdt in \`FolderPath\`, so no row satisfies both. Describe the process that carries the payload and leave the parent out, as [SigmaHQ's rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_msdt_arbitrary_command_execution.yml) does.

\`\`\`sigma live targets="kusto@microsoft_xdr" focus="6-11" [Solution]
title: Follina msdt launch
logsource:
  product: windows
  category: process_creation
detection:
  msdt:
    - Image|endswith: '\\msdt.exe'
    - OriginalFileName: msdt.exe
  follina:
    CommandLine|contains: 'IT_BrowseForFile='
  condition: msdt and follina
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Word launches msdt with a Follina style path traversal payload", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \\"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\\"", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE"},
  {"_expect": true, "_note": "The Windows script host launches msdt with the same Follina payload", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \\"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\\"", "ParentImage": "C:\\\\Windows\\\\System32\\\\wscript.exe"},
  {"_expect": false, "_note": "A user opens an invoice document in Word from Explorer", "Image": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "OriginalFileName": "WinWord.exe", "CommandLine": "\\"WINWORD.EXE\\" /n \\"C:\\\\Users\\\\alice\\\\Documents\\\\invoice.docx\\"", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "A user starts the network troubleshooter from Explorer", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe -id NetworkDiagnosticsWeb", "ParentImage": "C:\\\\Windows\\\\explorer.exe"}
]
\`\`\`

## Accounts and logon IDs

Defender splits \`DOMAIN\\user\` into \`AccountDomain\` and \`AccountName\`, and stores \`LogonId\` as a number, while Sigma rules written for Sysmon assume neither. You can read the converted query below, a shortened copy of SigmaHQ's [Elevated System Shell Spawned](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_elevated_system_shell.yml), for the two conditions that cannot match.

\`\`\`sigma live targets="kusto@microsoft_xdr" focus="11-15" [System shells]
title: Elevated system shell
logsource:
  product: windows
  category: process_creation
detection:
  selection_shell:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
      - '\\cmd.exe'
  selection_user:
    User|contains:
      - 'AUTHORI'
      - 'AUTORI'
    LogonId: '0x3e7'
  filter_main_svchost:
    ParentImage|endswith: '\\svchost.exe'
  condition: all of selection_* and not filter_main_svchost
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "The service control manager starts a cmd shell running as SYSTEM", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "NT AUTHORITY\\\\SYSTEM", "LogonId": "0x3e7", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"},
  {"_expect": false, "_note": "A logged-on user opens a cmd shell from Explorer", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\alice", "LogonId": "0x4c2a1", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "A Windows service host starts cmd as SYSTEM", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "NT AUTHORITY\\\\SYSTEM", "LogonId": "0x3e7", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe"}
]
\`\`\`

"NT AUTHORITY" is in \`AccountDomain\`, and \`LogonId\` holds the [number 999](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents), not \`0x3e7\`. The events pass because they use Sysmon's format, so your Sigma tests alone can't catch this, and for rules like it you'll need to write the hunt in Defender's terms by hand.

\`\`\`kusto [Hand-written: the same hunt in Defender's terms]
DeviceProcessEvents
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| where AccountDomain =~ "nt authority" and LogonId == 999
| where InitiatingProcessFileName !~ "svchost.exe"
\`\`\`

## No EventID

Defender's tables have no Windows Event IDs, so the pipeline drops \`EventID\` from Security log rules and keeps the rest, without a warning. If your rule's event ID carries the meaning, that changes what your rule detects.

\`\`\`sigma live targets="kusto@microsoft_xdr,kusto@azure_monitor" [Failed network logons]
title: Failed network logons
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType: 3
  condition: selection
\`\`\`

> [!DANGER] The converted rule matches every network logon
> Event 4625 means a failed logon. Without it, the XDR query also returns successful logons. Add \`| where ActionType == "LogonFailed"\` yourself.

\`DeviceLogonEvents\` also mixes aggregated reports with real logons. Count \`ActionType\` values before you filter on them.

## DeviceEvents

\`DeviceEvents\` holds antivirus events, named pipes, PowerShell commands and more, each with its own \`ActionType\` and details in the \`AdditionalFields\` JSON string. The pipeline sends Sysmon pipe and WMI events there but cannot reach inside \`AdditionalFields\`, so the rule below fails to convert: \`PipeName\` is not a column.

\`\`\`sigma live targets="kusto@microsoft_xdr" fails="kusto@microsoft_xdr" focus="6-8" [Named pipe]
title: PsExec service pipe
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 17
    PipeName|contains: '\\PSEXESVC'
  condition: selection
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "PsExec creates its stdin named pipe on host WS01", "EventID": 17, "PipeName": "\\\\PSEXESVC-WS01-4412-stdin"},
  {"_expect": false, "_note": "A Microsoft antimalware process creates its own named pipe", "EventID": 17, "PipeName": "\\\\MSSE-1234-server"}
]
\`\`\`

Microsoft's [C2 named pipe hunting query](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Command%20and%20Control/C2-NamedPipe.yaml) shows the KQL you need instead, parsing \`AdditionalFields\` before filtering on the pipe name.

\`\`\`kusto [Hand-written: named pipes in DeviceEvents]
DeviceEvents
| where ActionType == "NamedPipeEvent"
| extend ParsedFields = parse_json(AdditionalFields)
| where ParsedFields.PipeName has "psexesvc"
| project Timestamp, DeviceName, InitiatingProcessFolderPath, PipeName = tostring(ParsedFields.PipeName)
\`\`\`

## Rules that fail to convert

Tested with pySigma-backend-kusto 1.0.1 and \`microsoft_xdr\`:

| Rule uses | Result | What to do |
| --- | --- | --- |
| \`category: process_access\` | Error. The backend has no table for it. | Write KQL against \`DeviceEvents\` after checking your \`ActionType\` values. |
| A correlation rule | Error. Not supported. | Convert the base rule, then add \`summarize\` and a threshold. |
| A filter on \`Computer\` | Error. No Defender column. | Map \`Computer\` to \`DeviceName\` in your own pipeline. |
| \`cidr\` with an IPv6 range | Wraps it in \`ipv4_is_in_range\`, which does not match IPv6. | Use \`ipv6_is_in_range\` by hand. [Egress](/docs/deeper/egress) covers CIDR logic. |

## Case and operators

In KQL, \`=~\`, \`contains\` and \`endswith\` ignore case, but \`==\` does not. The backend picks the right operator, with one exception in sigma-cli. A wildcard inside a value, such as \`C:\\Users\\*\\update.exe\`, becomes \`matches regex\`, which compares case, so add \`(?i)\` to that pattern yourself. The queries on this site already have it.

> [!FIELD] Microsoft Threat Intelligence, 2021
> Microsoft's [HAFNIUM write-up](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/) shipped a hunting query for children of \`UMWorkerProcess.exe\` that compared names with \`==\`, so a differently cased name would not match.

Before reading on, switch the target and compare the operators with Microsoft's \`==\`.

\`\`\`sigma live targets="kusto@microsoft_xdr,splunk,esql" focus="5-11"
title: Exchange UM worker spawning a process
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\UMWorkerProcess.exe'
  filter:
    Image|endswith:
      - '\\wermgr.exe'
      - '\\WerFault.exe'
  condition: selection and not filter
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "The Exchange UM worker spawns cmd to run whoami, a web shell sign", "ParentImage": "C:\\\\Program Files\\\\Microsoft\\\\Exchange Server\\\\V15\\\\Bin\\\\UMWorkerProcess.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
  {"_expect": true, "_note": "The Exchange UM worker, logged in uppercase, spawns hidden PowerShell", "ParentImage": "C:\\\\Program Files\\\\Microsoft\\\\Exchange Server\\\\V15\\\\Bin\\\\UMWORKERPROCESS.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell -nop -w hidden"},
  {"_expect": false, "_note": "The Exchange UM worker starts Windows Error Reporting after a crash", "ParentImage": "C:\\\\Program Files\\\\Microsoft\\\\Exchange Server\\\\V15\\\\Bin\\\\UMWorkerProcess.exe", "Image": "C:\\\\Windows\\\\System32\\\\WerFault.exe", "CommandLine": "WerFault.exe -u -p 4120"}
]
\`\`\`

The second event matches in KQL, where Microsoft's \`InitiatingProcessFileName == "UMWorkerProcess.exe"\` missed it. The ES|QL tab has the same trap, as the [Elastic](/docs/elastic#three-query-languages) page explains. When you tune by hand, prefer \`has\` and \`has_all\` for whole terms: they use the term index, and \`has_all ("ntdsutil", "create full")\` survives reordered arguments.

## Hunt to detection

A hunt only runs when you remember to run it. A [custom detection rule](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) runs the same query on a schedule, and Defender requires it to return \`Timestamp\`, \`DeviceId\` and \`ReportId\` from the same event so the alert can point at the row. You'll follow these three steps for every converted rule.

<Steps>

### Sweep

Paste the converted query into Advanced Hunting with \`| summarize count() by DeviceName, ProcessCommandLine\`. The noise shows up in the first rows.

For rules on files and processes, summarise by \`SHA1\` instead and add \`| invoke FileProfile(SHA1, 1000)\`. The [FileProfile()](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-fileprofile-function) enrichment adds Microsoft's \`GlobalPrevalence\`, \`GlobalFirstSeen\` and \`Signer\` to each row, so a binary seen on millions of machines and signed by your software vendor sorts away from one first seen last week, unsigned. Bert-Jan Pals' [file enrichment query](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/blob/main/DFIR/Defender%20For%20Endpoint/MDE%20-%20FileEnrichmentOnSuspiciousFile.md) uses the same pattern. Microsoft lists the function for Defender XDR and for Sentinel in the Defender portal only, so a workspace still used from the Azure portal can't run it.

### Tune

Add exclusions to the Sigma rule as [filters](/docs/filtering), not to the KQL, so they survive conversion to other platforms.

### Promote

The pipeline below maps the fields and projects the required columns.

\`\`\`sigma live targets="kusto"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
\`\`\`
\`\`\`yaml pipeline
name: Defender custom detection rule
priority: 100
allowed_backends:
  - kusto
transformations:
  - id: defender_fields
    type: field_name_mapping
    mapping:
      Image: FolderPath
      OriginalFileName: ProcessVersionInfoOriginalFileName
      CommandLine: ProcessCommandLine
postprocessing:
  - id: defender_custom_detection
    type: simple_template
    template: |-
      DeviceProcessEvents
      | where {query}
      | project Timestamp, DeviceId, ReportId, DeviceName, AccountName, FolderPath, ProcessCommandLine
\`\`\`

</Steps>

A \`summarize\` drops the required columns, so when a rule counts, keep one real event per group with \`arg_max\`.

\`\`\`kusto [Keep the required columns]
DeviceProcessEvents
| where FileName =~ "certutil.exe" and ProcessCommandLine has "urlcache"
| summarize arg_max(Timestamp, ReportId, DeviceId), count() by DeviceName
\`\`\`

| Frequency | Data checked |
|---|---|
| Continuous (NRT) | Events as they are processed |
| Every hour | Past 4 hours |
| Every 3 hours | Past 12 hours |
| Every 12 hours | Past 48 hours |
| Every 24 hours | Past 30 days |

A new rule first checks the past 30 days, so a rule you have not swept floods the queue on day one. You should leave out any \`Timestamp\` filter, as Defender already limits the data to the frequency and a hand-written \`ago()\` can cut the window short.

## Limits and missing events

Advanced Hunting holds 30 days of data. A query runs for up to 10 minutes and returns at most 100,000 rows and 64 MB, and if your query hits a cap, you get partial results. You should aggregate early, filter on \`Timestamp\` first in hunts, and stream the tables to [Sentinel](/docs/sentinel) or another SIEM for long-term rules.

> [!FIELD] FalconForce, 2022
> Olaf Hartong tested what Defender for Endpoint uploads and found [caps and sampling](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x03-mde-telemetry-unreliability-and-log-augmentation-ec6e7e5f406f) on several event types, with DLL loads sampled heavily. Treat an empty result on \`DeviceImageLoadEvents\` or \`DeviceNetworkEvents\` as "not seen", and anchor important rules on \`DeviceProcessEvents\`.

> [!TIP] Check audit policy before blaming a rule
> Some Defender for Endpoint telemetry comes from Windows' own event logging, so a Group Policy audit setting on one OU can leave those hosts without rows your rule needs. FalconForce's [audit settings write-up](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x02-audit-settings-and-telemetry-1d0af3ebfb27) compares the required settings with the Windows defaults and shares a script to check them. When a converted rule is silent on one business unit and fires elsewhere, run \`DeviceEvents | summarize count() by ActionType, DeviceName\` for that OU's hosts against a healthy OU before you touch the Sigma logic.

## References

- [Microsoft Learn: Advanced hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [Microsoft Learn: Advanced hunting limits](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-limits)
- [Microsoft Learn: Advanced hunting best practices](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices)
- [Microsoft Learn: Create custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn: DeviceLogonEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table)
- [Microsoft Learn: DeviceEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- [Microsoft Learn: DeviceFileEvents reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)
- [Microsoft Learn: KQL string operators](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators)
- [pySigma Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto)
- [Azure-Sentinel: C2 named pipe hunting query](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Command%20and%20Control/C2-NamedPipe.yaml)
- [SigmaHQ: Follina msdt rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_msdt_arbitrary_command_execution.yml)
- [SigmaHQ: Elevated System Shell Spawned](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_elevated_system_shell.yml)
- [Microsoft: HAFNIUM targeting Exchange Servers](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/)
- [FalconForce: MDE telemetry unreliability](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x03-mde-telemetry-unreliability-and-log-augmentation-ec6e7e5f406f)
- [Bert-Jan Pals: Hunting queries and detection rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules)
- [FalconForce: MDE internals 0x02, audit settings and telemetry](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x02-audit-settings-and-telemetry-1d0af3ebfb27)
- [Microsoft Learn: FileProfile() function](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-fileprofile-function)
- [Bert-Jan Pals: File enrichment on a suspicious file](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/blob/main/DFIR/Defender%20For%20Endpoint/MDE%20-%20FileEnrichmentOnSuspiciousFile.md)
`;export{e as default};
//# sourceMappingURL=defender-B7T_NiCX.js.map