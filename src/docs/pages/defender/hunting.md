---
icon: hunt
title: Advanced hunting
description: Column, table and limit traps in Defender XDR advanced hunting.
badges: ["kusto", "microsoft_xdr", "DeviceProcessEvents"]
---

Advanced hunting looks like any other KQL console, but Defender's tables follow their own rules. One row can describe two processes, one table can hold dozens of event types, and some columns carry a different meaning from the Sigma field that maps to them. A converted Sigma rule can run without error and still ask the wrong question.

This page collects the traps that catch hunters and rule authors most often. [Microsoft Defender](/docs/defender) covers the basics of converting a rule with the `microsoft_xdr` [pipeline](/docs/pipelines). [Sentinel vs Defender](/docs/sentinel) explains how advanced hunting differs from a Sentinel workspace.

## Two processes per row

Every row in `DeviceProcessEvents` describes a process start, and it names two processes. The columns that start with `Process`, plus `FileName` and `FolderPath`, describe the new process. The columns that start with `InitiatingProcess` describe the parent that started it. `InitiatingProcessParentFileName` goes one step further and holds the grandparent's file name, without its path.

The other tables have no new process, so they only have the `InitiatingProcess` columns, and those describe the process that did the work. In `DeviceNetworkEvents` that is the process that opened the connection, and in `DeviceFileEvents` it is the process that wrote the file. The same column prefix means "parent" in one table and "actor" in the next.

| Sigma field | `DeviceProcessEvents` | `DeviceNetworkEvents` | `DeviceFileEvents` |
|---|---|---|---|
| `Image` | `FolderPath` | `InitiatingProcessFolderPath` | `InitiatingProcessFolderPath` |
| `ParentImage` | `InitiatingProcessFolderPath` | Not mapped | Not mapped |
| `User` | `AccountName` | `InitiatingProcessAccountName` | `RequestAccountName` |

The `microsoft_xdr` pipeline handles the switch for you, as the table shows. The last cell is a trap of its own. In `DeviceFileEvents`, [`RequestAccountName`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents) holds the account that started the activity remotely, so a file rule on a local user compares against the wrong column.

The trap bites hardest when you write a rule from a process tree you saw in the portal. The portal shows Word above msdt, so it is tempting to write a rule about Word.

> [!FIELD] SigmaHQ, 2022
> Researchers at nao_sec [flagged the Follina document](https://twitter.com/nao_sec/status/1530196847679401984) on 27 May 2022. Two days later SigmaHQ had a [rule for it](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_msdt_arbitrary_command_execution.yml). The rule anchors on `msdt.exe` and its own command line, not on the Office parent, so it also fires when the same trick arrives through another program.

Before reading on, try to fix the rule below so that both Follina launches match. The hunter who wrote it described the attack as "Word runs msdt with the Follina parameters". Switch to the KQL output and read which column each condition lands in.

```sigma live targets="kusto@microsoft_xdr" focus="6-10" [Exercise]
title: Follina from Word
logsource:
  product: windows
  category: process_creation
detection:
  word:
    Image|endswith: '\WINWORD.EXE'
  follina:
    CommandLine|contains: 'IT_BrowseForFile='
  condition: word and follina
```
```json events
[
  {"_expect": true, "_note": "Word starts msdt", "Image": "C:\\Windows\\System32\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\"", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"},
  {"_expect": true, "_note": "script starts msdt", "Image": "C:\\Windows\\System32\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\"", "ParentImage": "C:\\Windows\\System32\\wscript.exe"},
  {"_expect": false, "_note": "Word opens a file", "Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "OriginalFileName": "WinWord.exe", "CommandLine": "\"WINWORD.EXE\" /n \"C:\\Users\\alice\\Documents\\invoice.docx\"", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "real troubleshooter", "Image": "C:\\Windows\\System32\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe -id NetworkDiagnosticsWeb", "ParentImage": "C:\\Windows\\explorer.exe"}
]
```

Both conditions describe the row's own process, which the pipeline maps to `FolderPath` and `ProcessCommandLine`. Word's own command line never contains the Follina parameters, and msdt's row has msdt in `FolderPath`, so no row can satisfy both. Describe the process that carries the payload, and only add a parent condition if you need one.

```sigma live targets="kusto@microsoft_xdr" focus="6-11" [Solution]
title: Follina msdt launch
logsource:
  product: windows
  category: process_creation
detection:
  msdt:
    - Image|endswith: '\msdt.exe'
    - OriginalFileName: msdt.exe
  follina:
    CommandLine|contains: 'IT_BrowseForFile='
  condition: msdt and follina
```
```json events
[
  {"_expect": true, "_note": "Word starts msdt", "Image": "C:\\Windows\\System32\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\"", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"},
  {"_expect": true, "_note": "script starts msdt", "Image": "C:\\Windows\\System32\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\"", "ParentImage": "C:\\Windows\\System32\\wscript.exe"},
  {"_expect": false, "_note": "Word opens a file", "Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "OriginalFileName": "WinWord.exe", "CommandLine": "\"WINWORD.EXE\" /n \"C:\\Users\\alice\\Documents\\invoice.docx\"", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "real troubleshooter", "Image": "C:\\Windows\\System32\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe -id NetworkDiagnosticsWeb", "ParentImage": "C:\\Windows\\explorer.exe"}
]
```

When you hunt by hand, the same rule reads naturally in KQL. Project the `InitiatingProcess` columns next to the process columns, so each row shows both halves of the tree.

```kusto [Hand-written: Follina hunt]
DeviceProcessEvents
| where FileName =~ "msdt.exe" and ProcessCommandLine has "IT_BrowseForFile"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine,
    FileName, ProcessCommandLine
```

## Accounts and logon IDs

Defender splits an account into `AccountDomain` and `AccountName`, where Windows logs often show `DOMAIN\user` in one field. Defender also stores `LogonId` as a number. Sigma rules written for [Sysmon](/docs/sources) assume neither, and the pipeline maps their fields one to one.

SigmaHQ's [Elevated System Shell Spawned](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_elevated_system_shell.yml) hunting rule shows both problems. The rule below is a shortened copy. Read the converted query for the two conditions that cannot match Defender data.

```sigma live targets="kusto@microsoft_xdr" focus="11-15" [System shells]
title: Elevated system shell
logsource:
  product: windows
  category: process_creation
detection:
  selection_shell:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\cmd.exe'
  selection_user:
    User|contains:
      - 'AUTHORI'
      - 'AUTORI'
    LogonId: '0x3e7'
  filter_main_svchost:
    ParentImage|endswith: '\svchost.exe'
  condition: all of selection_* and not filter_main_svchost
```
```json events
[
  {"_expect": true, "_note": "SYSTEM shell", "Image": "C:\\Windows\\System32\\cmd.exe", "User": "NT AUTHORITY\\SYSTEM", "LogonId": "0x3e7", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": false, "_note": "user shell", "Image": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\alice", "LogonId": "0x4c2a1", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "svchost child", "Image": "C:\\Windows\\System32\\cmd.exe", "User": "NT AUTHORITY\\SYSTEM", "LogonId": "0x3e7", "ParentImage": "C:\\Windows\\System32\\svchost.exe"}
]
```

The query checks `AccountName contains "AUTHORI"`, but in Defender "NT AUTHORITY" sits in `AccountDomain`, and `AccountName` holds only `system`. It also compares `LogonId` with the string `0x3e7`, while the column holds the [number 999](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents). The events match because they use Sysmon's format, which is exactly why Sigma tests alone do not catch this.

```kusto [Hand-written: the same hunt in Defender's terms]
DeviceProcessEvents
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| where AccountDomain =~ "nt authority" and LogonId == 999
| where InitiatingProcessFileName !~ "svchost.exe"
```

> [!WARNING] Passing tests, empty results
> A rule can pass every Sigma test and still return nothing in Defender, because the tests use Sysmon's field formats. After converting, run the query over 30 days. A rule that should hit and returns zero rows usually has a column or type mismatch like this one.

## ActionType and DeviceEvents

Most Defender tables hold several kinds of event, told apart by `ActionType`. `DeviceNetworkEvents` has successful, failed and inbound connections side by side, and `DeviceLogonEvents` mixes real logons with aggregated reports. Count the values first, then filter on the ones you mean.

`DeviceEvents` is the catch-all. It holds antivirus and exploit protection events, named pipes, PowerShell commands and more, each with its own `ActionType`. The details live in `AdditionalFields`, a JSON string you have to parse.

```kusto [Hand-written: profile DeviceEvents]
DeviceEvents
| where Timestamp > ago(7d)
| summarize count() by ActionType
| order by count_ desc
```

The `microsoft_xdr` pipeline sends Sysmon pipe and WMI events to `DeviceEvents`, but it cannot reach inside `AdditionalFields`. The named pipe rule below fails to convert, because `PipeName` is not a column.

```sigma live targets="kusto@microsoft_xdr" focus="6-8" [Named pipe]
title: PsExec service pipe
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 17
    PipeName|contains: '\PSEXESVC'
  condition: selection
```
```json events
[
  {"_expect": true, "_note": "PsExec pipe", "EventID": 17, "PipeName": "\\PSEXESVC-WS01-4412-stdin"},
  {"_expect": false, "_note": "other pipe", "EventID": 17, "PipeName": "\\MSSE-1234-server"}
]
```

Microsoft's own [C2 named pipe hunting query](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Command%20and%20Control/C2-NamedPipe.yaml) shows the KQL you need instead. It filters on `ActionType == "NamedPipeEvent"`, parses `AdditionalFields` and matches the pipe name inside it.

```kusto [Hand-written: named pipes in DeviceEvents]
DeviceEvents
| where ActionType == "NamedPipeEvent"
| extend ParsedFields = parse_json(AdditionalFields)
| where ParsedFields.PipeName has "psexesvc"
| project Timestamp, DeviceName, InitiatingProcessFolderPath, PipeName = tostring(ParsedFields.PipeName)
```

## Missing events

Defender does not send every event its sensor sees. To limit upload volume it caps and samples some event types, and network and image load events are the usual examples. Microsoft offers [aggregated reporting](https://learn.microsoft.com/en-us/defender-endpoint/aggregated-reporting) as a partial answer, which adds summary rows such as `ConnectionSuccessAggregatedReport` to `DeviceNetworkEvents`.

> [!FIELD] FalconForce, 2022
> Olaf Hartong tested what Defender for Endpoint uploads and described [caps and sampling](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x03-mde-telemetry-unreliability-and-log-augmentation-ec6e7e5f406f) on several event types, with DLL loads sampled heavily. His conclusion was that no events in the portal does not mean nothing happened on the device. Treat an empty result for these tables as "not seen", not "did not happen".

Process events are the most complete table, so anchor important rules there where you can. A rule on `DeviceImageLoadEvents` or `DeviceNetworkEvents` is still worth having, but do not read its silence as proof.

> [!FIELD] Microsoft, 2021
> In the Solorigate second stage, the attackers spawned [dllhost.exe with no command line](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/) before risky actions, which Microsoft called a rare event. Rare process shapes like that are what `DeviceProcessEvents` captures well. Hunting for `isempty(ProcessCommandLine)` on processes that normally take arguments is cheap and worth scheduling.

## Query limits

Advanced hunting holds 30 days of Defender data. Each query can run for up to 10 minutes, and results are capped by row count and total size, at 100,000 rows and 64 MB at the time of writing. Queries also draw on a CPU quota that depends on tenant size and refreshes every 15 minutes, so one heavy query can block the next.

A query that hits a cap returns partial results, so a count taken from it is too low. Aggregate early with `summarize`, filter on `Timestamp` first, and prefer `has` over `contains` for whole terms. The [Microsoft Defender](/docs/defender#kql-tips) page has more of these tips.

## Custom detection rules

A hunt only runs when someone runs it. A [custom detection rule](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) runs it on a schedule and raises alerts. Its frequency decides how far back each run reads.

| Frequency | Data checked |
|---|---|
| Continuous (NRT) | Events as they are processed |
| Every hour | Past 4 hours |
| Every 3 hours | Past 12 hours |
| Every 12 hours | Past 48 hours |
| Every 24 hours | Past 30 days |

When you save a new rule, it first checks the past 30 days of data, so a noisy rule floods the queue on day one. The continuous frequency only accepts simpler queries, so check Microsoft's list before choosing it.

The query must return the columns Defender needs to build an alert. For Defender for Endpoint tables, `Timestamp`, `DeviceId` and `ReportId` must come from the same event. A plain conversion returns them, because it returns every column. A `summarize` drops them, so use `arg_max` to keep one real event per group, as the [Microsoft Defender](/docs/defender#hunt-to-detection) page shows.

## References

- [Microsoft Learn: Advanced hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [Microsoft Learn: Advanced hunting limits](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-limits)
- [Microsoft Learn: Create custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Microsoft Learn: DeviceEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- [Microsoft Learn: DeviceProcessEvents reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)
- [Microsoft Learn: DeviceFileEvents reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)
- [Microsoft Learn: Aggregated reporting](https://learn.microsoft.com/en-us/defender-endpoint/aggregated-reporting)
- [Azure-Sentinel: C2 named pipe hunting query](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Command%20and%20Control/C2-NamedPipe.yaml)
- [SigmaHQ: Follina msdt rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_msdt_arbitrary_command_execution.yml)
- [SigmaHQ: Elevated System Shell Spawned](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_elevated_system_shell.yml)
- [FalconForce: MDE telemetry unreliability](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x03-mde-telemetry-unreliability-and-log-augmentation-ec6e7e5f406f)
- [Microsoft: Solorigate second-stage activation](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/)
- [pySigma Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto)
