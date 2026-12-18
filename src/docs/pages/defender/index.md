---
icon: defender
title: Microsoft Defender
description: Convert rules to Advanced Hunting KQL and promote them to custom detections.
badges: ["windows / process_creation", "windows / security"]
---

Microsoft Defender XDR keeps endpoint, identity and email telemetry in [Advanced Hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview), where you query it with KQL. Sigma rules convert to that KQL with the [Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto), but the conversion has gaps, and a few of them fail silently. This page covers the mapping, the gaps and the path from a hunt to a scheduled detection.

## Tables and fields

Sigma rules for Windows are written against Windows event logs, with fields such as `Image` and `CommandLine`. Defender XDR does not store those logs. It stores its own tables, such as [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) and `DeviceLogonEvents`, with their own column names.

The `microsoft_xdr` [pipeline](/docs/pipelines) bridges the two by choosing the right table for the rule's [log source](/docs/sources) and renaming each field to its Defender column.

```sigma live targets="kusto@microsoft_xdr" [Certutil download]
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```

[Sentinel](/docs/sentinel) uses KQL too, but its `SecurityEvent` table keeps the Windows event log fields under different names again. The table compares the mappings for the most common process fields. Sentinel has no column for the original file name, so a rule that needs it cannot convert there.

| Sigma | Defender XDR | Sentinel / Log Analytics |
|---|---|---|
| `Image` | `FolderPath` | `NewProcessName` |
| `CommandLine` | `ProcessCommandLine` | `CommandLine` |
| `OriginalFileName` | `ProcessVersionInfoOriginalFileName` | Not available. The pipeline refuses the rule. |
| `ParentImage` | `InitiatingProcessFolderPath` | `ParentProcessName` |

> [!NOTE] Same language, different tables
> Defender XDR and Sentinel both use KQL, but they query different tables. Use the `microsoft_xdr` pipeline for the Defender portal and the `azure_monitor` pipeline for `SecurityEvent` in a Sentinel workspace.

## No EventID

Many Sigma rules for the Windows Security log identify the event by its `EventID`. Defender's tables have no Windows Event IDs, so when the `microsoft_xdr` pipeline converts such a rule, it drops `EventID` and keeps the other conditions. The rule below converts for both Defender XDR and Sentinel, so you can compare what each target keeps.

```sigma live targets="kusto@microsoft_xdr,kusto@azure_monitor" [Failed network logons]
title: Failed network logons
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType: 3
  condition: selection
```

> [!DANGER] The converted rule matches every network logon
> Event 4625 means a failed logon. Without it, the XDR query also returns successful logons. Add the outcome yourself with `| where ActionType == "LogonFailed"`.

The conversion gives no warning when it drops `EventID`, so the only way to catch the problem is to check every converted Security rule for it before you deploy.

## What does not convert

Dropping `EventID` is the quiet failure. The others are loud, which is better: the backend refuses the rule and tells you why. We tested the cases below with pySigma-backend-kusto 1.0.1 and the `microsoft_xdr` pipeline.

| Rule uses | Result | What to do |
| --- | --- | --- |
| `category: process_access` | Error. No table is mapped for the category. | Write the KQL by hand against `DeviceEvents`, after checking which `ActionType` values your tenant records. |
| A correlation rule | Error. The backend does not support correlations. | Convert the base rule, then add `summarize` and a threshold yourself. |
| A filter on `Computer` | Error. The field has no Defender column. | Map `Computer` to `DeviceName` in your own pipeline. |
| `cidr` with an IPv6 range | Converts, but wraps the range in `ipv4_is_in_range`. | Use `ipv6_is_in_range` by hand, or keep IPv6 ranges out of the rule. |

> [!WARNING] IPv6 ranges never match
> `ipv4_is_in_range(RemoteIP, "2001:db8::/32")` is valid KQL, so the query runs and returns nothing for IPv6 traffic. [Egress](/docs/deeper/egress) covers the CIDR logic in more depth. Check every converted rule that uses `cidr` before you deploy it.

## Hunt to detection

[Advanced Hunting](/docs/defender/hunting) is the place to try a converted rule against real data, but a hunt only runs when someone runs it. Once a query proves useful, you can promote it to a custom detection rule that runs on a schedule. The steps below take the certutil rule from a first sweep to a rule that Defender accepts.

<Steps>

### Sweep

Paste the converted query into Advanced Hunting and add `| summarize count() by DeviceName, ProcessCommandLine`. Grouping the results this way brings the most common matches to the top, and most of the noise shows up in the first few rows.

### Tune

When you find benign matches, add exclusions to the Sigma rule as filters rather than editing the KQL. The exclusions then stay with the rule, so it still works when you convert it for other platforms. [Testing rules](/docs/testing) shows how to add a filter and test it.

### Promote

A [custom detection rule](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) must return the `Timestamp`, `DeviceId` and `ReportId` columns, and a plain conversion does not guarantee them. The pipeline below maps the fields and adds those columns to the output.

```sigma live targets="kusto"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```
```yaml pipeline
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
```

> [!WARNING] Leave the time filter out
> Microsoft's guidance is to avoid filtering a custom detection on `Timestamp`. Defender already limits the data to the rule's frequency, and a hand-written `ago()` can cut that window short. Use the time filter in Advanced Hunting while you sweep, then remove it before you promote.

</Steps>

## Where Defender fits

Advanced Hunting keeps a limited window of data, and custom detections run on a fixed schedule. That makes Defender a good place to hunt but a limited place for long-term alerting. If you also run Sentinel or another SIEM, stream the Defender tables there and keep the long-term rules in that SIEM.

Case handling is the other thing to watch. In KQL, `=~` and `contains` ignore case, but `==` does not. The backend picks the right operator when it converts a rule, but hand edits often use `==` by habit and then miss events with different casing.

> [!FIELD] Microsoft Threat Intelligence, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's [HAFNIUM write-up](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/) shipped a hunting query for child processes of `UMWorkerProcess.exe` that excluded only `wermgr.exe` and `WerFault.exe`. It compared names with `==`, which is case-sensitive, so a differently cased name would slip past.

The same idea is a short Sigma rule, and the conversion picks case-insensitive operators for you. Before reading on, switch the target and compare the operators with Microsoft's `==`.

```sigma live targets="kusto@microsoft_xdr,splunk,esql" focus="5-11"
title: Exchange UM worker spawning a process
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\UMWorkerProcess.exe'
  filter:
    Image|endswith:
      - '\wermgr.exe'
      - '\WerFault.exe'
  condition: selection and not filter
level: high
```
```json events
[
  {"_expect": true, "_note": "web shell child", "ParentImage": "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Bin\\UMWorkerProcess.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
  {"_expect": true, "_note": "upper case", "ParentImage": "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Bin\\UMWORKERPROCESS.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -nop -w hidden"},
  {"_expect": false, "_note": "error reporting", "ParentImage": "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Bin\\UMWorkerProcess.exe", "Image": "C:\\Windows\\System32\\WerFault.exe", "CommandLine": "WerFault.exe -u -p 4120"}
]
```

Defender's `endswith` ignores case, so the second event matches in KQL as well as in the test above. Microsoft's original query used `InitiatingProcessFileName == "UMWorkerProcess.exe"` and would have missed it. The ES|QL tab has the same trap, because `ends_with` there is case-sensitive, which the [Elastic](/docs/elastic) track explains.

## KQL tips

The tips below come up most often when you edit converted queries or write custom detections by hand. Each one fixes a mistake that is easy to make and hard to notice, because the query still runs and returns the wrong rows.

Use `has` for whole words when you tune a query by hand. `has` uses the term index, while `contains` scans every value, so `has` is much faster. The results can differ as well, because `has` matches whole terms only: `"KustoExplorerQueryRun" has "Explorer"` is false.

> [!FIELD] Microsoft Threat Intelligence, 2023
> The [Volt Typhoon hunting queries](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) are one line each, such as `ProcessCommandLine has_all ("ntdsutil", "create full", "pro")`. `has_all` requires every term in any order, which survives reordered arguments that a single `contains` string would miss.

Keep the required columns when you aggregate. `summarize` drops every column that is not grouped or computed, which removes the `Timestamp`, `DeviceId` and `ReportId` columns that a custom detection needs. Use `arg_max` to take them from one real event, as the first example below does.

Know which command line you mean. `ProcessCommandLine` belongs to the new process, and `InitiatingProcessCommandLine` belongs to its parent. Mixing the two makes a rule look at the wrong process.

Profile logon events before you write rules on them. `DeviceLogonEvents` contains aggregated report types besides `LogonSuccess` and `LogonFailed`, so count the values of `ActionType` first, as the second example does, and filter on the ones you need.

Swap the time column when you port a query between products. Defender XDR uses `Timestamp`, and Sentinel uses `TimeGenerated`.

```kusto [Keep the required columns]
DeviceProcessEvents
| where FileName =~ "certutil.exe" and ProcessCommandLine has "urlcache"
| summarize arg_max(Timestamp, ReportId, DeviceId), count() by DeviceName
```
```kusto [Profile logon events]
DeviceLogonEvents
| where Timestamp > ago(7d)
| summarize count() by ActionType, LogonType
```

## References

- [Advanced Hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [DeviceLogonEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table)
- [Create custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [KQL string operators](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators)
- [pySigma Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto)
- [Bert-Jan Pals: Hunting queries and detection rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules)
- [Rod Trent: Must Learn KQL](https://github.com/rod-trent/MustLearnKQL)
- [Advanced Hunting best practices](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices)
- [Microsoft: HAFNIUM targeting Exchange Servers (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/)
- [Microsoft: Volt Typhoon living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
