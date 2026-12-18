---
title: Microsoft Defender
description: Advanced Hunting is a hunting console first. Convert rules to KQL to sweep the fleet, then promote the few that hold up.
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

## The EventID that disappears

Defender has no Event IDs. The pipeline drops `EventID` and keeps the rest.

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

> [!DANGER] This now matches every network logon
> `4625` meant "failed". Without it, the XDR query returns successful logons too. Add the outcome yourself: `| where ActionType == "LogonFailed"`.

Check every converted Security rule for a dropped `EventID`. It fails silently.

## Hunt first, then detect

<Steps>

### Sweep

Paste the query into Advanced Hunting. Add `| summarize count() by DeviceName, ProcessCommandLine` and read the top rows. Most noise shows up here.

### Tune

Write the exclusions back into the Sigma rule as a filter, not into the KQL. The rule stays portable. See [Test and tune](/docs/testing).

### Promote

A custom detection rule must return `Timestamp`, `DeviceId` and `ReportId`. A pipeline adds them, plus a time bound.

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
- **`=~` and `contains` ignore case. `==` doesn't.** The backend picks the right one; hand edits often don't.
- **Prefer `has` over `contains` for whole tokens when you hand-tune.** It uses the term index and is much faster.

## References

- [Advanced Hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [DeviceLogonEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table)
- [Create custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [KQL string operators](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators)
- [pySigma Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto)
