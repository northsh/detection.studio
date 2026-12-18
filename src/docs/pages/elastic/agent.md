---
icon: agent
title: Elastic Agent
description: Elastic Agent integrations write ECS fields into named data streams. This page shows which fields and streams a converted rule should use.
badges: ["windows / process_creation", "windows / security"]
---

## Field names

Sigma rules for Windows use the field names from Sysmon and the Windows event log, such as `Image` and `CommandLine`. Elastic Agent stores the same data under Elastic Common Schema (ECS) names, so a rule that kept the Sysmon names would search fields that do not exist. The `ecs_windows` pipeline solves this by renaming each Sigma field to its ECS equivalent during conversion. The table lists the mappings you will see most often.

| Sigma | ECS |
|---|---|
| `Image` | `process.executable` |
| `CommandLine` | `process.command_line` |
| `OriginalFileName` | `process.pe.original_file_name` |
| `ParentImage` | `process.parent.executable` |
| `EventID` (Security) | `event.code` |

## Data streams

Elastic Agent writes each integration's events into its own data stream, and a converted ES|QL rule needs to know which streams to read. By default the conversion uses `from *`, which searches every index rather than the streams that hold the events. Replace `from *` with the streams your integrations write to. You can edit each query by hand, but a pipeline can make the change for every rule at once, as the example below does for process creation rules.

```sigma live targets="esql@ecs_windows"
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
name: Process data streams
priority: 100
allowed_backends:
  - esql
postprocessing:
  - id: process_streams
    type: replace
    pattern: '^from \* metadata'
    replacement: 'from logs-windows.sysmon_operational-*, logs-endpoint.events.process-* metadata'
    rule_conditions:
      - type: logsource
        category: process_creation
```

The pipeline only applies to rules with the `process_creation` category, so rules for other log sources still search `from *`. To set up the same thing for other categories, find the stream for each log source in the table below and add a matching postprocessing step.

| Integration | Data stream | Sigma log source |
|---|---|---|
| Windows (Sysmon channel) | `logs-windows.sysmon_operational-*` | `windows / process_creation` and other Sysmon categories |
| System (Security channel) | `logs-system.security-*` | `windows / security` |
| Windows (PowerShell channel) | `logs-windows.powershell_operational-*` | `windows / ps_script` |
| Elastic Defend | `logs-endpoint.events.process-*` | `windows / process_creation` |

> [!TIP] Sysmon and Defend overlap
> Sysmon and Elastic Defend both record process starts, and both write them with the same ECS fields. If a host runs both, each process start is stored twice and a rule that reads both streams will alert twice. Choose one stream for each group of hosts.

## Security events

Rules for the Windows Security log, such as the failed logon rule below, also convert to ECS. The `EventID` becomes `event.code`, as the field table above shows.

```sigma live targets="esql@ecs_windows"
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

Not every Security field has an ECS name. `LogonType` stays under `winlog.event_data`, because ECS has no common field for it, so a query that you write by hand needs to use the full `winlog.event_data` path.

## References

- [Elastic Agent: Windows integration](https://www.elastic.co/docs/reference/integrations/windows)
- [Elastic Agent: System integration](https://www.elastic.co/docs/reference/integrations/system)
- [Elastic Defend](https://www.elastic.co/docs/reference/integrations/endpoint)
- [ECS process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)
- [Data stream naming scheme](https://www.elastic.co/docs/reference/fleet/data-streams)
