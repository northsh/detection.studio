---
icon: defender
title: Microsoft Defender
description: Advanced Hunting in Defender XDR is built for interactive hunting with KQL. This page shows how converted Sigma rules map to Defender's tables and how to turn a useful hunt into a custom detection.
badges: ["windows / process_creation", "windows / security"]
---

## Defender tables and field names

Sigma rules for Windows are written against Windows event logs, with fields such as `Image` and `CommandLine`. Defender XDR does not store those logs. It stores its own tables, such as `DeviceProcessEvents` and `DeviceLogonEvents`, with their own column names. The `microsoft_xdr` pipeline bridges the two by choosing the right table for the rule's log source and renaming each field to its Defender column.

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

Sentinel uses KQL too, but its `SecurityEvent` table keeps the Windows event log fields under different names again. The table compares the mappings for the most common process fields. Sentinel has no column for the original file name, so a rule that needs it cannot convert there.

| Sigma | Defender XDR | Sentinel / Log Analytics |
|---|---|---|
| `Image` | `FolderPath` | `NewProcessName` |
| `CommandLine` | `ProcessCommandLine` | `CommandLine` |
| `OriginalFileName` | `ProcessVersionInfoOriginalFileName` | Not available. The pipeline refuses the rule. |
| `ParentImage` | `InitiatingProcessFolderPath` | `ParentProcessName` |

> [!NOTE] Same language, different tables
> Defender XDR and Sentinel both use KQL, but they query different tables. Use the `microsoft_xdr` pipeline for the Defender portal and the `azure_monitor` pipeline for `SecurityEvent` in a Sentinel workspace.

## The pipeline drops EventID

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

## From hunt to detection

Advanced Hunting is the place to try a converted rule against real data, but a hunt only runs when someone runs it. Once a query proves useful, you can promote it to a custom detection rule that runs on a schedule. The steps below take the certutil rule from a first sweep to a rule that Defender accepts.

<Steps>

### Sweep

Paste the converted query into Advanced Hunting and add `| summarize count() by DeviceName, ProcessCommandLine`. Then read the top rows. Grouping the results this way brings the most common matches to the top, and most of the noise will show up in the first few rows.

### Tune

When you find benign matches, add exclusions to the Sigma rule as filters rather than editing the KQL. The exclusions then stay with the rule, so it still works when you convert it for other platforms. [Test before you ship](/docs/testing) shows how to add a filter and test it.

### Promote

A custom detection rule must return the `Timestamp`, `DeviceId` and `ReportId` columns, and a plain conversion does not guarantee them. The pipeline below maps the fields, adds those columns to the output and limits the search to the last hour.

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
      | where Timestamp > ago(1h)
      | where {query}
      | project Timestamp, DeviceId, ReportId, DeviceName, AccountName, FolderPath, ProcessCommandLine
```

</Steps>

## Where Defender fits in a detection program

Advanced Hunting keeps a limited window of data, and custom detections run on a fixed schedule. That makes Defender a good place to hunt but a limited place for long-term alerting. If you also run Sentinel or another SIEM, stream the Defender tables there and keep the long-term rules in that SIEM.

Case handling is the other thing to watch. In KQL, `=~` and `contains` ignore case, but `==` does not. The backend picks the right operator when it converts a rule, but hand edits often use `==` by habit and then miss events with different casing.

## Tips for KQL

The tips below come up most often when you edit converted queries or write custom detections by hand. Each one fixes a mistake that is easy to make and hard to notice, because the query still runs and simply returns the wrong rows.

Use `has` for whole words when you tune a query by hand. `has` uses the term index, while `contains` scans every value, so `has` is much faster. The results can differ as well, because `has` matches whole terms only: `"KustoExplorerQueryRun" has "Explorer"` is false.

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
