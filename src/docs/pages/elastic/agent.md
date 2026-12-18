---
icon: agent
title: Elastic Agent
description: The ECS fields and data streams that converted rules should use.
badges: ["windows / process_creation", "windows / security"]
---

Sigma rules for Windows use the field names from Sysmon and the Windows event log, such as `Image` and `CommandLine`. Elastic Agent stores the same data under [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) (ECS) names, so a rule that kept the Sysmon names would search fields that do not exist. This page covers the field renames, the data streams a rule should read, and the Security log fields that ECS leaves out.

## Field names

The `ecs_windows` [pipeline](/docs/pipelines) renames each Sigma field to its ECS equivalent during conversion. The table lists the mappings you will see most often.

| Sigma | ECS |
|---|---|
| `Image` | `process.executable` |
| `CommandLine` | `process.command_line` |
| `OriginalFileName` | `process.pe.original_file_name` |
| `ParentImage` | `process.parent.executable` |
| `EventID` (Security) | `event.code` |

## Data streams

Elastic Agent writes each integration's events into its own data stream, and a converted ES|QL rule needs to know which streams to read. By default the conversion uses `from *`, which searches every index. A pipeline can replace that for every rule at once, as the example below does for process creation rules.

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

The pipeline only applies to rules with the `process_creation` category, so rules for other [log sources](/docs/sources) still search `from *`. For other categories, find the stream in the table below and add a matching postprocessing step.

| Integration | Data stream | Sigma log source |
|---|---|---|
| Windows (Sysmon channel) | `logs-windows.sysmon_operational-*` | `windows / process_creation` and other Sysmon categories |
| System (Security channel) | `logs-system.security-*` | `windows / security` |
| Windows (PowerShell channel) | `logs-windows.powershell_operational-*` | `windows / ps_script` |
| Elastic Defend | `logs-endpoint.events.process-*` | `windows / process_creation` |

> [!TIP] Sysmon and Defend overlap
> Sysmon and Elastic Defend both record process starts, and both write them with the same ECS fields. If a host runs both, each process start is stored twice and a rule that reads both streams will alert twice. Choose one stream for each group of hosts.

A short stream list is the right default for your own rules. Elastic's shared content has the opposite problem, because it has to work in every customer's estate.

> [!FIELD] Elastic detection-rules, 2020
> Elastic's [Suspicious CertUtil Commands](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_suspicious_certutil_commands.toml) rule, first written in February 2020, now reads nine index patterns, from `logs-endpoint.events.process-*` and Sysmon to the CrowdStrike, SentinelOne and [Microsoft Defender](/docs/defender) integrations. It also matches `process.args : ("?urlcache", "?verifyctl", ...)`, where the `?` wildcard accepts both `-` and `/`. That is the EQL version of Sigma's `windash` modifier.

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

Not every Security field has an ECS name. `LogonType` stays under `winlog.event_data`, so the converted query compares `winlog.event_data.LogonType` with the number as a string, `"3"`.

> [!FIELD] Elastic integrations, 2021
> The System integration's [Security ingest pipeline](https://github.com/elastic/integrations/blob/main/packages/system/data_stream/security/elasticsearch/ingest_pipeline/standard.yml) also copies each logon type into `winlog.logon.type` as a name, so `3` becomes `Network` and `9` becomes `NewCredentials`. Elastic's own rules query the name, as in [First Time Seen NewCredentials Logon Process](https://github.com/elastic/detection-rules/blob/main/rules/windows/privilege_escalation_newcreds_logon_rare_process.toml). Both fields hold the same fact, so pick one per rule and do not mix numbers into the name field.

The stream matters as much as the field name. Security events do not always arrive through the System integration.

> [!WARNING] Forwarded events use another stream
> Security events that reach Elastic through Windows Event Forwarding land in `logs-windows.forwarded-*`, not `logs-system.security-*`. Elastic's Security log rules list both, together with `winlogbeat-*`. A pipeline that names only `logs-system.security-*` misses every forwarded host.

## References

- [Elastic Agent: Windows integration](https://www.elastic.co/docs/reference/integrations/windows)
- [Elastic Agent: System integration](https://www.elastic.co/docs/reference/integrations/system)
- [Elastic Defend](https://www.elastic.co/docs/reference/integrations/endpoint)
- [ECS process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)
- [Data stream naming scheme](https://www.elastic.co/docs/reference/fleet/data-streams)
- [Elastic integrations: System Security ingest pipeline](https://github.com/elastic/integrations/blob/main/packages/system/data_stream/security/elasticsearch/ingest_pipeline/standard.yml)
- [Elastic rule: Suspicious CertUtil Commands](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_suspicious_certutil_commands.toml)
- [Elastic rule: First Time Seen NewCredentials Logon Process](https://github.com/elastic/detection-rules/blob/main/rules/windows/privilege_escalation_newcreds_logon_rare_process.toml)
