---
icon: windows
title: Windows in Splunk
description: The field and source names that the Windows add-on sets.
badges: ["windows / security", "windows / process_creation"]
---

Most Windows data reaches Splunk through an add-on, and the add-on decides what the events look like once they are indexed. It chooses the `source` value and the field names, and those do not always match the names that Sigma rules use. A rule that converts cleanly can therefore return nothing, with no error to explain why.

This page covers the two places where that mismatch usually appears, the event number field and the source name. It ends with the logon types that are most useful in Windows rules.

## EventCode, not EventID

Sigma rules for the Windows Security log identify events by a field called `EventID`. The [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742) extracts the same number into a field called `EventCode` instead. A converted rule that searches for `EventID` therefore finds nothing on add-on data unless a [pipeline](/docs/pipelines) or a field alias maps one name to the other. The target menu below shows how each pipeline handles a rule for failed network logons.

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

Only the `splunk_windows` pipeline rewrites the field and adds a source, so it is the one that fits add-on data. The other two leave `EventID` as it is, which works only when you have set up the mapping yourself.

| Pipeline | Output | Fits |
|---|---|---|
| `splunk_windows` | `source="WinEventLog:Security" EventCode=4625` | The Windows add-on with classic event log inputs |
| `windows-audit` | `EventID=4625` | Data where you alias `EventID` yourself |
| none | `EventID=4625` | Nothing, until you add an index |

## Source names

The `source` value depends on how the input was configured on each forwarder. The add-on can render events in a classic format or as XML, and that setting changes the prefix of the source name. A pipeline that hard-codes one prefix silently misses every event collected with the other.

| Input | `source` | Notes |
|---|---|---|
| Classic (`renderXml = false`) | `WinEventLog:Security` | What `splunk_windows` expects. |
| XML (`renderXml = true`) | `XmlWinEventLog:Security` | The same fields, plus more of them. Pipelines that hard-code `WinEventLog:` miss it. |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Always XML. Field names match Sigma's (`Image`, `CommandLine`). |

> [!FIELD] Splunk Threat Research Team, 2019
> The ESCU [`wineventlog_security` macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml) matches four things at once: the `wineventlog_security` event type, `Channel="security"`, and both the classic and XML source names. The team that writes Splunk's own content does not trust one source name, and a Sigma pipeline for mixed estates should not either.

Run `| tstats count where index=* by source, sourcetype` once to see the source names your data has. Put those names in the pipeline rather than relying on the add-on's defaults.

## Logon types

Windows logon events such as 4624 and 4625 carry a `LogonType` field that says how the logon happened. Filtering on the type turns a noisy logon rule into a useful one, because each type points to a different kind of activity. The table lists the types that most often appear in detection rules.

| `LogonType` | Meaning | Watch for |
|---|---|---|
| 2 | Interactive | Admin logons on servers |
| 3 | Network | [Password spraying](https://attack.mitre.org/techniques/T1110/003/), lateral movement (with 4625) |
| 9 | NewCredentials | `runas /netonly`, [pass-the-hash](https://attack.mitre.org/techniques/T1550/002/) tooling |
| 10 | RemoteInteractive | [RDP](https://attack.mitre.org/techniques/T1021/001/) from unusual sources |

Type 9 is rare in normal use, which makes it one of the better signals in the Security log.

> [!FIELD] Roberto Rodriguez, 2017
> SigmaHQ's [Successful Overpass the Hash Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_overpass_the_hash.yml) rule, based on his [threat hunting write-up](https://web.archive.org/web/20220419045003/https://cyberwardog.blogspot.com/2017/04/chronicles-of-threat-hunter-hunting-for.html), matches 4624 with `LogonType: 9`, `LogonProcessName: seclogo` and `AuthenticationPackageName: Negotiate`. That is the trace left by Mimikatz `sekurlsa::pth`, and its only listed [false positive](/docs/testing) is `runas /netonly`.

Type 10 is less reliable than the table suggests. A rule that looks for failed RDP logons with `LogonType: 10` alone can stay silent through a whole brute-force attempt.

> [!WARNING] NLA turns RDP failures into type 3
> With Network Level Authentication enabled, the credentials are checked over the network before the RDP session exists. Sophos X-Ops [notes](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation) that a failed RDP logon then shows up as 4625 with `LogonType: 3`. Count type 3 failures per source as well, and check which hosts have NLA turned on.

## References

- [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742)
- [Event 4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SigmaHQ Windows rules](https://github.com/SigmaHQ/sigma/tree/master/rules/windows)
- [Splunk ESCU: wineventlog_security macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml)
- [SigmaHQ: Successful Overpass the Hash Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_overpass_the_hash.yml)
- [Sophos X-Ops: RDP queries for investigation](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation)
- [Event 4624: An account was successfully logged on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
