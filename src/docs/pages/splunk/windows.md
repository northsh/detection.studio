---
icon: windows
title: Windows in Splunk
description: The Windows add-on sets the source and renames fields. Your rules and pipelines have to use the same names.
badges: ["windows / security", "windows / process_creation"]
---

## The add-on uses EventCode

The [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742) extracts the event number as `EventCode`. A rule that says `EventID` finds nothing unless something maps it.

```sigma live targets="splunk@splunk_windows,splunk@windows-audit,splunk"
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

| Pipeline | Output | Fits |
|---|---|---|
| `splunk_windows` | `source="WinEventLog:Security" EventCode=4625` | The Windows add-on with classic event log inputs |
| `windows-audit` | `EventID=4625` | Data where you alias `EventID` yourself |
| none | `EventID=4625` | Nothing, until you add an index |

## Check your sources

| Input | `source` | Notes |
|---|---|---|
| Classic (`renderXml = false`) | `WinEventLog:Security` | What `splunk_windows` expects. |
| XML (`renderXml = true`) | `XmlWinEventLog:Security` | Same fields, more of them. Pipelines that hard-code `WinEventLog:` miss it. |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Always XML. Field names match Sigma's (`Image`, `CommandLine`). |

> [!TIP] Check before you trust a pipeline
> Run `| tstats count where index=* by source, sourcetype` once. Your real source names go in the pipeline, not the add-on's defaults.

## Logon types worth a rule

| `LogonType` | Meaning | Watch for |
|---|---|---|
| 2 | Interactive | Admin logons on servers |
| 3 | Network | Spraying, lateral movement (with 4625) |
| 9 | NewCredentials | `runas /netonly`, pass-the-hash tooling |
| 10 | RemoteInteractive | RDP from unusual sources |

## References

- [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742)
- [Event 4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SigmaHQ Windows rules](https://github.com/SigmaHQ/sigma/tree/master/rules/windows)
