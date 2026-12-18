---
icon: agent
title: Elastic Agent
description: Elastic Agent integrations write ECS fields into named data streams. Point each rule at the right streams and fields.
badges: ["windows / process_creation", "windows / security"]
---

## Field names

The `ecs_windows` pipeline maps Sigma's Windows fields to ECS.

| Sigma | ECS |
|---|---|
| `Image` | `process.executable` |
| `CommandLine` | `process.command_line` |
| `OriginalFileName` | `process.pe.original_file_name` |
| `ParentImage` | `process.parent.executable` |
| `EventID` (Security) | `event.code` |

## Data streams

Replace `from *` with the streams your integrations write to. A pipeline can do this for every rule.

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

| Integration | Data stream | Sigma log source |
|---|---|---|
| Windows (Sysmon channel) | `logs-windows.sysmon_operational-*` | `windows / process_creation` and other Sysmon categories |
| System (Security channel) | `logs-system.security-*` | `windows / security` |
| Windows (PowerShell channel) | `logs-windows.powershell_operational-*` | `windows / ps_script` |
| Elastic Defend | `logs-endpoint.events.process-*` | `windows / process_creation` |

> [!TIP] Sysmon and Defend overlap
> Both write process starts with the same ECS fields. Pick one stream per group of hosts, or each event will alert twice.

## Security events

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

`LogonType` stays under `winlog.event_data`, because ECS has no common field for it.

## References

- [Elastic Agent: Windows integration](https://www.elastic.co/docs/reference/integrations/windows)
- [Elastic Agent: System integration](https://www.elastic.co/docs/reference/integrations/system)
- [Elastic Defend](https://www.elastic.co/docs/reference/integrations/endpoint)
- [ECS process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)
- [Data stream naming scheme](https://www.elastic.co/docs/reference/fleet/data-streams)
