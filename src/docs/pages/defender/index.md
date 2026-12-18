---
icon: defender
title: Microsoft Defender
description: Advanced Hunting is built for interactive hunting. Convert rules to KQL to search your devices, then turn the useful ones into custom detections.
badges: ["windows / process_creation", "windows / security"]
---

Defender XDR stores its own tables (`DeviceProcessEvents`, `DeviceLogonEvents`), not Windows event logs. The `microsoft_xdr` pipeline picks the table and renames the fields.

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

| Sigma | Defender XDR | Sentinel / Log Analytics |
|---|---|---|
| `Image` | `FolderPath` | `NewProcessName` |
| `CommandLine` | `ProcessCommandLine` | `CommandLine` |
| `OriginalFileName` | `ProcessVersionInfoOriginalFileName` | Not available. The pipeline refuses the rule. |
| `ParentImage` | `InitiatingProcessFolderPath` | `ParentProcessName` |

> [!NOTE] Same language, different tables
> Defender XDR and Sentinel both speak KQL. Use `microsoft_xdr` for the Defender portal, `azure_monitor` for `SecurityEvent` in a Sentinel workspace.

## The pipeline drops EventID

Defender's tables have no Windows Event IDs, so the pipeline drops `EventID` and keeps the other conditions.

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
> Event 4625 means a failed logon. Without it, the XDR query also returns successful logons. Add the outcome yourself: `| where ActionType == "LogonFailed"`.

Check every converted Security rule for a dropped `EventID`, because the conversion gives no warning.

## From hunt to detection

<Steps>

### Sweep

Paste the query into Advanced Hunting. Add `| summarize count() by DeviceName, ProcessCommandLine` and read the top rows. Most of the noise will show up in the first few rows.

### Tune

Add exclusions to the Sigma rule as filters rather than editing the KQL, so the rule still works on other platforms. [Test before you ship](/docs/testing) shows how.

### Promote

A custom detection rule must return `Timestamp`, `DeviceId` and `ReportId`. The pipeline below adds them, along with a time limit.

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

## Opinions

- **Hunt in Defender, alert in your SIEM.** Advanced Hunting keeps a limited window and custom detections run on a fixed schedule. Stream the tables to Sentinel or your SIEM for long-term rules.
- **`=~` and `contains` ignore case, but `==` does not.** The backend picks the right operator, but hand edits often don't.
- **Prefer `has` over `contains` for whole tokens when you hand-tune.** It uses the term index and is much faster.

## Tips for KQL

- **Keep the required columns when you aggregate.** `summarize` drops them, so take them from one real event with `arg_max`.
- **Know which command line you mean.** `ProcessCommandLine` belongs to the new process. `InitiatingProcessCommandLine` belongs to its parent.
- **Use `has` for whole words.** `has` uses the term index, while `contains` scans. The results differ too: `"KustoExplorerQueryRun" has "Explorer"` is false.
- **Profile logon events before writing rules.** `DeviceLogonEvents` includes aggregated report types besides `LogonSuccess` and `LogonFailed`.
- **Swap the time column when you port a query.** Defender XDR uses `Timestamp`, and Sentinel uses `TimeGenerated`.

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
