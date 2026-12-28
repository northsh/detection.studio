# Windows Security log

> Exact triggers, audit settings and gaps for logon, scheduled task, share access, clock, log clearing and filtering platform events in the Security log.

Source: https://detection.studio/docs/sources/windows-security

Each Windows computer keeps its own Security log, so one attack leaves different events on the source and the target. Most events here depend on an advanced audit subcategory, and three of those are off by default. Set them through Group Policy as [Windows audit policy](https://detection.studio/docs/coverage/telemetry#windows-audit-policy) describes. Events that domain controllers write for Kerberos, NTLM and directory changes are on [Domain controller events](https://detection.studio/docs/sources/active-directory).

## 1102 Security log cleared

| Property | Detail |
| --- | --- |
| Written when | An account clears the Security log on this computer, by any tool |
| Not written when | The log fills up (1104), or Windows archives it and starts a new file (1105) |
| Setting | None. Windows writes it by default, whatever the audit policy says |
| Volume | Near zero. Microsoft says you typically shouldn't see it |

Event 1102 comes from the event logging service (`Microsoft-Windows-Eventlog`), while the other events here come from `Microsoft-Windows-Security-Auditing`, so a collection filter on the auditing provider drops it. Match the provider as well as the ID, as SigmaHQ's rule does.

The account is in `SubjectUserName`, stored under `UserData` in the event XML where other Security events use `EventData`. A parser that reads `EventData` alone delivers the event without a name. `SubjectLogonId` joins it to the 4624 that opened the session. Clearing any other log writes System event 104, covered in [log tampering](https://detection.studio/docs/deeper/log-tampering).

Rules that read it: [Log tampering](https://detection.studio/docs/deeper/log-tampering).

## 4616 system time changes

| Property | Detail |
| --- | --- |
| Written when | Any process sets the system clock, including the routine corrections by the Windows Time service |
| Setting | None. Microsoft documents it as logged whatever "Security State Change" is set to |
| Volume | Low, mostly the Windows Time service |

Windows records small corrections too. Microsoft's sample event moves the clock by less than a millisecond, so compare `PreviousTime` with `NewTime` before you rate an alert. Both are in UTC.

The Windows Time service appears as `svchost.exe` under LOCAL SERVICE (`S-1-5-19`), and an exclusion needs both values since `svchost.exe` hosts other services too. `ProcessName` can also be a stand-in for the real program. The sample names `dllhost.exe`, the COM surrogate, under a user's account. [Time tampering](https://detection.studio/docs/deeper/time-tampering) has the rule and its exclusions.

Rules that read it: [Time tampering](https://detection.studio/docs/deeper/time-tampering).

## 4624 successful logons

| Property | Detail |
| --- | --- |
| Written when | Windows creates a logon session on this computer for a user, computer or service |
| Not written when | The logon fails (4625), or this computer is only the source of a network logon |
| Written on | The computer that was logged on to |
| Setting | Audit "Logon" for success, on by default |
| Volume | Low on workstations, medium on domain controllers and servers |

A user who opens a share on FS01 leaves a type 3 logon on FS01. Type 9 is the exception. `runas /netonly` creates its session on the source computer, with the local user in `TargetUserName` and the borrowed account in `TargetOutboundUserName`, and Windows doesn't validate the borrowed credentials, so the event is written even when the password is wrong.

| `LogonType` | Session |
| --- | --- |
| 2 | Console, with `LogonProcessName` `User32` |
| 3 | Network, such as a share |
| 4 and 5 | Batch and service |
| 7 | Workstation unlocked |
| 9 | New credentials, with `LogonProcessName` `seclogo` |
| 10 | Remote Desktop |
| 11 | Cached credentials, with no domain controller contacted |

The address and workstation fields hold whatever the authenticating service passed to LSASS. Kerberos logons usually have no `WorkstationName`. With NTLM the client supplies that name, so a [relayed logon](https://detection.studio/docs/advanced/sccm-abuse) shows the victim's. `LogonProcessName` is `Schannel` when the credential was a TLS client certificate, as in [certificate logons to LDAP](https://detection.studio/docs/deeper/adcs-abuse).

Rules that read it: [Authentication coercion](https://detection.studio/docs/deeper/coercion), [Configuration Manager abuse](https://detection.studio/docs/advanced/sccm-abuse), [Honey credentials and canaries](https://detection.studio/docs/deeper/honeytokens), [Pass the hash](https://detection.studio/docs/deeper/pass-the-hash), [RDP tunnelling](https://detection.studio/docs/deeper/rdp-tunnelling).

## 4625 failed logons

| Property | Detail |
| --- | --- |
| Written when | A logon attempt on this computer fails, for any logon type and any reason |
| Not written when | Kerberos pre-authentication fails first, which the domain controller logs as [4771](https://detection.studio/docs/sources/active-directory#4771-failed-pre-authentication) |
| Written on | The computer that refused the logon |
| Setting | Audit "Logon" for failure, on by default since Windows 10 1809, and "Account Lockout" for failure to cover locked accounts |
| Volume | Low on workstations, medium on domain controllers and servers |

`IpAddress` is `-` when the authenticating service gave LSASS no address. Failed TLS client certificates look like this, with `LogonType` `3`, `LogonProcessName` `Schannel` and an empty or missing account name. Console failures carry `127.0.0.1` with port `0`. Drop both values before you count failures per source, or unrelated hosts merge into one [spray](https://detection.studio/docs/deeper/spraying).

The reason can be in either status field. An unknown user has `0xC000006D` in `Status` and the detail, `0xC0000064`, in `SubStatus`. For a locked account the reason moves to `Status` as `0xC0000234` and `SubStatus` is `0x0`, so a rule on `SubStatus` alone misses it.

Rules that read it: [Honey credentials and canaries](https://detection.studio/docs/deeper/honeytokens), [Password spraying](https://detection.studio/docs/deeper/spraying).

## 4698 scheduled tasks created

| Property | Detail |
| --- | --- |
| Written when | A new scheduled task is registered through the Task Scheduler, whichever tool asked for it |
| Not written when | An existing task is edited (4702), or a process writes the task straight into the registry |
| Setting | Audit "Other Object Access Events" for success, off by default |
| Volume | Low, by Microsoft's estimate |

`SubjectUserName` is the account that asked for the task, and the account it runs as is in the `UserId` element of `TaskContent`, next to the command and triggers. Windows 10 1903 added `ClientProcessId`.

GhostTask, run as SYSTEM, creates tasks by writing keys under `TaskCache\Tree`, and Atomic Red Team documents that no 4698 follows, so you need a registry rule on that key as well. [Scheduled tasks](https://detection.studio/docs/deeper/scheduled-tasks) covers both, along with the variables that hide a path in the XML.

Rules that read it: [Scheduled tasks](https://detection.studio/docs/deeper/scheduled-tasks).

## 5145 share access checks

| Property | Detail |
| --- | --- |
| Written when | A client asks for access to a file, folder or named pipe over a share and Windows checks the request |
| Not written when | NTFS permissions refuse the access after the share allowed it |
| Written on | The computer that hosts the share |
| Setting | Audit "Detailed File Share" for success and failure, off by default |
| Volume | High on file servers, and on domain controllers through SYSVOL |

Shares have no SACL, so the setting covers every share on the computer. Event 5140 in the "File Share" subcategory is written once per connection, while 5145 repeats for each file.

Named pipes are reached through `IPC$`. `ShareName` is then `\\*\IPC$`, with a literal asterisk, and `RelativeTargetName` is the pipe name without a path, such as `svcctl`. Rules for [coercion](https://detection.studio/docs/deeper/coercion) and [service creation](https://detection.studio/docs/advanced/ntsvcs-lateral-movement) depend on those two fields.

`AccessMask` and `AccessList` hold the rights requested. A successful `WriteData` shows that the client could write, and the file events on the host show whether it did.

Rules that read it: [Authentication coercion](https://detection.studio/docs/deeper/coercion), [Registry hive dumps](https://detection.studio/docs/deeper/hive-dumps), [Service creation over ntsvcs](https://detection.studio/docs/advanced/ntsvcs-lateral-movement).

## 5447 filtering platform filters

| Property | Detail |
| --- | --- |
| Written when | A Windows Filtering Platform filter is added or changed, by Windows Firewall or any other program |
| Not written when | A stored filter loads as the Base Filtering Engine starts, which writes 5441 |
| Setting | Audit "Other Policy Change Events" for success, off by default |
| Volume | High during Group Policy updates |

SigmaHQ's EDRSilencer rule and Splunk's data source both name "Filtering Platform Policy Change" as the setting. That subcategory covers 5441. Microsoft lists 5447 under "Other Policy Change Events", and the sample events that Microsoft and Splunk publish agree, since both carry that subcategory's `Task` number, `13573`.

`FilterName` and `ProviderName` are text chosen by the program that added the filter. `ChangeType`, `Action` and `FilterType` arrive as codes such as `%%16384` for an added filter. `ProcessId` comes without an image path, so join it to process creation. [Silencing endpoint detection and response (EDR) agents](https://detection.studio/docs/deeper/edr-silencing) matches on the action, layer and condition.

Rules that read it: [EDR silencing with WFP](https://detection.studio/docs/deeper/edr-silencing).

## References

- [Microsoft: Other Events, on by default](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/other-events)
- [Microsoft: 4616, the system time was changed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [Microsoft: 4624, an account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft: 4625, an account failed to log on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft: Audit Detailed File Share](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-detailed-file-share)
- [Microsoft: Audit Other Policy Change Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-policy-change-events)
- [Microsoft: Audit policy recommendations and defaults](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)
- [Atomic Red Team: T1053.005, scheduled tasks](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1053.005/T1053.005.md)
