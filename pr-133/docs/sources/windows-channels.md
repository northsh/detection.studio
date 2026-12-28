# Other Windows channels

> Exact triggers, settings and gaps for the System, PowerShell, Defender, Windows Firewall, BITS and LDAP client events that Sigma rules read.

Source: https://detection.studio/docs/sources/windows-channels

These events come from Windows components that write to their own channels, so the audit policy behind the [Security log](https://detection.studio/docs/sources/windows#audit-policy) doesn't switch them on or off. Most of them need no setting on the host, and your agent only has to collect the channel. PowerShell needs a policy for full coverage, and the LDAP client needs a debug trace. Yamato Security lists 1 MB as the default size of the Defender, BITS and firewall logs, so [raise the sizes](https://detection.studio/docs/sources/windows#log-size-and-overwriting) before you rely on them.

## System 104 log cleared

| Property | Detail |
| --- | --- |
| Written when | Someone clears an event log, and the event names the cleared log and the account |
| Written on | The host, in the System log |
| Setting | None. Collect the System log |

The event log service writes this event itself. A cleared Security log has [its own event, 1102](https://detection.studio/docs/deeper/log-tampering#the-cleared-log-events), written to the Security log, so you need both channels to see every clear.

The cleared log's name is in a `Channel` field under `UserData`. The event header has a `Channel` field too, which reads `System` on every 104. SigmaHQ's 104 rules compare `Channel` with names such as `Microsoft-Windows-PowerShell/Operational`, so they need the first one, and you should check that your agent keeps it. Windows 11 24H2 and Server 2025 define a second version of the event that adds `ClientProcessId`, the process that asked for the clear.

Rules that read it: [Log tampering](https://detection.studio/docs/deeper/log-tampering).

## System 7045 service installs

| Property | Detail |
| --- | --- |
| Written when | The Service Control Manager installs a new service or driver service, before anything starts it |
| Not written when | An existing service starts or stops (7036) or changes its start type (7040) |
| Written on | The host that got the service, even if the request came over the network |
| Setting | None. Collect the System log |

`CreateService` asks the Service Control Manager to add a key under `HKLM\SYSTEM\CurrentControlSet\Services`, and 7045 reports that request. A tool that writes the key itself makes no such request, so look for it in [registry values](https://detection.studio/docs/sources/windows-endpoint#categories-a-configuration-turns-off) instead. Some [vulnerable driver](https://detection.studio/docs/deeper/byovd) loaders work that way.

The event carries `ServiceName`, `ImagePath`, `ServiceType`, `StartType` and `AccountName`. `AccountName` is the account the service runs as, which says nothing about who installed it. Windows translates some System log values into the host's language, so prefer `ImagePath` and `ServiceName` over text in `ServiceType` or `StartType`.

Rules that read it: [Remote service creation](https://detection.studio/docs/deeper/remote-services), [Service creation over ntsvcs](https://detection.studio/docs/advanced/ntsvcs-lateral-movement).

## PowerShell 4104 script blocks

| Property | Detail |
| --- | --- |
| Written when | PowerShell first runs a script block, after compiling it, whether typed, scripted or decoded at run time |
| Not written when | The same compiled block runs again |
| Written on | The host that runs the block, in `Microsoft-Windows-PowerShell/Operational`, or `PowerShellCore/Operational` for PowerShell 7 |
| Setting | Turn on PowerShell Script Block Logging, set separately for Windows PowerShell and PowerShell 7 |

A script passed to `-EncodedCommand` or `Invoke-Expression` becomes a block of its own, so its decoded text gets logged. The text is the source as PowerShell received it, and a string split as `'Down'+'load'` stays split.

PowerShell 7's source shows two more behaviors. A block that contains a listed string such as `Add-Type`, `VirtualAlloc` or `FromBase64String` is logged at Warning level with the policy unset, but not with the policy set to disabled. A block of 20,000 characters or more is cut into parts of random size that share a `ScriptBlockId`, so a rule that needs two strings in one `ScriptBlockText` can miss. `MessageNumber` and `MessageTotal` give the order for joining them.

Rules that read it: [Configuration Manager abuse](https://detection.studio/docs/advanced/sccm-abuse).

## Defender Antivirus

| Property | Detail |
| --- | --- |
| Written when | Real-time protection is turned off (5001), or a Defender Antivirus configuration value changes (5007) |
| Not written when | Tamper protection blocks the change, which writes 5013 instead |
| Written on | The host, in `Microsoft-Windows-Windows Defender/Operational` |
| Setting | None. The channel is on by default |

5001 reports a state and carries only the product name and version. 5007 reports a setting, with the registry path and data before and after, so an added exclusion shows up there. Changing one real-time feature, such as behavior monitoring, writes 5004. Turning off virus scanning writes 5012.

The raw 5007 field is `New Value`, with a space. Sigma rules write `NewValue`, so an exclusion rule matches nothing until your [field mapping](https://detection.studio/docs/data-quality/field-mapping) joins the two. Don't read the user in the event header as the culprit either. In SigmaHQ's recorded samples it is `S-1-5-18`, the LocalSystem account.

Rules that read it: [Defender tampering](https://detection.studio/docs/deeper/defender-tampering).

## Windows Firewall

| Property | Detail |
| --- | --- |
| Written when | A rule is added to the host's Windows Defender Firewall rule list |
| Not written when | An existing rule is edited (2005, 2073 or 2099) or deleted (2006 or 2052) |
| Written on | The host, in `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` |
| Setting | No audit policy. Collect the channel |

The event ID depends on the build. The IDs in this table come from the event manifests of each release.

| Build | IDs for an added rule |
| --- | --- |
| Windows 10 22H2, Windows 11 21H2, Server 2022 | 2004 |
| Windows 11 22H2 (22621) | 2004, 2071 |
| Server 2025, January 2026 update (26100.32230) | 2004, 2071, 2097 |

Newer builds keep the older definitions, so match all three. `Direction` is 1 for inbound and 2 for outbound, and `Action` is 2 for block and 3 for allow. `ModifyingApplication` names the process that made the change, but `New-NetFirewallRule` works through WMI and shows up as `WmiPrvSE.exe`.

Rules that read it: [Silent hosts](https://detection.studio/docs/deeper/silent-hosts).

## BITS client

| Property | Detail |
| --- | --- |
| Written when | The BITS service creates a transfer job for any program that asks for one (event 3) |
| Not written when | A program adds files to an existing job, or an existing job resumes |
| Written on | The host, in `Microsoft-Windows-Bits-Client/Operational` |
| Setting | None. The channel is on by default |

Event 3 records the job, before any file is attached to it. It has `jobTitle`, `jobOwner`, `processPath` and `processId`, and no URL. The address is in event 16403 as `RemoteName`, and both events carry `jobId`, so you can join them.

`processPath` is the program that asked for the job. Windows 7, 8.1 and Server 2008 R2 define event 3 without it, so a rule on `processPath` matches nothing on those hosts. Server 2016 and later have it. The requester chooses `jobTitle`, so an attacker can copy the name of a browser updater.

Rules that read it: [BITS jobs](https://detection.studio/docs/deeper/bits-jobs).

## LDAP client traces

| Property | Detail |
| --- | --- |
| Written when | A program on the host sends an LDAP search through `wldap32.dll` while the debug trace is running (event 30) |
| Not written when | The tool has its own LDAP code, or runs on a host you don't trace |
| Written on | The host that sends the search, in `Microsoft-Windows-LDAP-Client/Debug` |
| Setting | Turn on the debug channel, or run an ETW collector or an endpoint detection and response (EDR) agent that reads the provider |
| Volume | High. One event per search |

Windows leaves debug channels off and hides them in Event Viewer, and turning one on clears the events already in it. Microsoft meant them for short troubleshooting sessions, so use an ETW consumer for permanent collection. Microsoft's own tracing steps also add a registry subkey per process name under `HKLM\System\CurrentControlSet\Services\ldap\Tracing`.

`SearchFilter` is the filter text, `DistinguishedName` the search base and `AttributeList` the attributes requested. The event records the request, so it can't tell you what came back. It identifies the program only by `ProcessId`, so join it to [process creation](https://detection.studio/docs/sources/windows-endpoint) for the image.

Rules that read it: [LDAP reconnaissance](https://detection.studio/docs/deeper/ldap-recon).

## References

- [nasbench: event provider manifests for each Windows build](https://github.com/nasbench/EVTX-ETW-Resources)
- [Microsoft: CreateServiceW function](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)
- [PowerShell source: script block logging in CompiledScriptBlock.cs](https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/engine/runtime/CompiledScriptBlock.cs)
- [Microsoft: Defender Antivirus event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
- [Microsoft: FW_RULE_ACTION values in MS-FASP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fasp/702e3c23-c9d8-43db-8380-b4c670dd7f7d)
- [Microsoft: Using ETW to troubleshoot LDAP connections](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/troubleshoot/troubleshoot-ldap-using-etw)
- [Unit 42: LDAP enumeration and event 30](https://unit42.paloaltonetworks.com/lightweight-directory-access-protocol-based-attacks)
- [Yamato Security: Windows log settings and default sizes](https://github.com/Yamato-Security/EnableWindowsLogSettings)
