---
icon: windows
title: Windows in Splunk
description: The Windows add-on sets the source and renames fields as it collects events. Your rules and pipelines have to use the same names, or they match nothing.
badges: ["windows / security", "windows / process_creation"]
---

Most Windows data reaches Splunk through an add-on, and the add-on decides what the events look like once they are indexed. It chooses the `source` value and the field names, and those choices do not always match the names that Sigma rules use. A rule that converts cleanly can therefore return nothing, with no error to explain why. This page covers the two places where that mismatch usually appears, the event number field and the source name, and ends with the logon types that are most useful in Windows rules.

## The Windows add-on names the event number EventCode

Sigma rules for the Windows Security log identify events by a field called `EventID`. The [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742) extracts the same number into a field called `EventCode` instead. A converted rule that searches for `EventID` therefore finds nothing on add-on data unless a pipeline or a field alias maps one name to the other. The example below is a rule for failed network logons, and the target menu shows how each pipeline handles the field.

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

Only the `splunk_windows` pipeline rewrites the field and adds a source, so it is the one that fits data collected by the add-on. The other two leave `EventID` as it is, which works only when you have set up the mapping yourself.

| Pipeline | Output | Fits |
|---|---|---|
| `splunk_windows` | `source="WinEventLog:Security" EventCode=4625` | The Windows add-on with classic event log inputs |
| `windows-audit` | `EventID=4625` | Data where you alias `EventID` yourself |
| none | `EventID=4625` | Nothing, until you add an index |

## Check which source names your inputs produce

The `source` value depends on how the input was configured on each forwarder. The add-on can render events in a classic format or as XML, and the setting changes the prefix of the source name. A pipeline that hard-codes one prefix silently misses every event collected with the other, so you need to know which formats your environment actually uses.

| Input | `source` | Notes |
|---|---|---|
| Classic (`renderXml = false`) | `WinEventLog:Security` | What `splunk_windows` expects. |
| XML (`renderXml = true`) | `XmlWinEventLog:Security` | The same fields, plus more of them. Pipelines that hard-code `WinEventLog:` miss it. |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Always XML. Field names match Sigma's (`Image`, `CommandLine`). |

> [!TIP] Check before you trust a pipeline
> Run `| tstats count where index=* by source, sourcetype` once to see the source names your data really has. Put those names in the pipeline rather than relying on the add-on's defaults.

## Logon types that are worth a rule

Windows logon events such as 4625 carry a `LogonType` field that says how the logon happened. Filtering on the type is what turns a noisy logon rule into a useful one, because each type points to a different kind of activity. The table lists the types that most often appear in detection rules and the behaviour each one helps you find.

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
