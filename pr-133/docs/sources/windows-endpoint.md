# Sysmon and EDR events

> The exact circumstances in which Sysmon and EDR sensors write process, network, file, registry, pipe and WMI events, and the settings that suppress them.

Source: https://detection.studio/docs/sources/windows-endpoint

Sigma's Windows categories, such as `process_access` and `registry_set`, name an activity, and Sysmon or an endpoint detection and response (EDR) sensor supplies the event. pySigma's Sysmon pipeline turns each of the categories below into an event ID, apart from `file_rename`. The activity alone is not enough, because Sysmon also checks its [configuration](https://detection.studio/docs/coverage/telemetry#sysmon) before it writes the event, and an exclude rule there overrides an include rule. Each table names the filter tag to check.

## Process creation

| Property | Detail |
| --- | --- |
| Written when | A new process starts, logged as Sysmon event 1, Security event 4688 or both |
| Not written when | A `ProcessCreate` exclusion matches (Sysmon), or the audit subcategory is off (4688) |
| Written on | The host that runs the process, including one started from another machine |
| Setting | Sysmon `ProcessCreate`, or Audit "Process Creation" for success plus the command line policy |
| Volume | High |

Sysmon and the Security log name the same facts differently. Event 4688 holds the integrity level as a SID in `MandatoryLabel` (`S-1-16-8192`), where Sysmon has `IntegrityLevel`, and it stores process IDs in hexadecimal. It has no `OriginalFileName`, so a rule for [renamed binaries](https://detection.studio/docs/deeper/renamed) needs event 1.

Read the account fields with care. In 4688, `SubjectUserName` is the account that asked for the process, and `TargetUserName` is filled when the new process runs under a different logon.

<details>
<summary>26 technique pages with rules that read it</summary>

[Accessibility feature backdoors](https://detection.studio/docs/deeper/accessibility-features), [Base64 offsets](https://detection.studio/docs/deeper/encoded), [BITS jobs](https://detection.studio/docs/deeper/bits-jobs), [Carets and quotes](https://detection.studio/docs/deeper/obfuscation), [ClickFix and fake CAPTCHAs](https://detection.studio/docs/deeper/clickfix), [Configuration Manager abuse](https://detection.studio/docs/advanced/sccm-abuse), [Defender tampering](https://detection.studio/docs/deeper/defender-tampering), [EDR silencing with WFP](https://detection.studio/docs/deeper/edr-silencing), [Fake system processes](https://detection.studio/docs/deeper/masquerading), [ISO and LNK delivery](https://detection.studio/docs/deeper/iso-lnk-delivery), [LDAP reconnaissance](https://detection.studio/docs/deeper/ldap-recon), [Log tampering](https://detection.studio/docs/deeper/log-tampering), [LOLBin downloads](https://detection.studio/docs/deeper/lolbin-downloads), [NTDS.dit extraction](https://detection.studio/docs/deeper/ntds), [Office child processes](https://detection.studio/docs/deeper/office-child-processes), [RDP tunnelling](https://detection.studio/docs/deeper/rdp-tunnelling), [Registry hive dumps](https://detection.studio/docs/deeper/hive-dumps), [Renamed binaries](https://detection.studio/docs/deeper/renamed), [Shadow copy deletion](https://detection.studio/docs/deeper/shadow-copies), [Silent hosts](https://detection.studio/docs/deeper/silent-hosts), [Time tampering](https://detection.studio/docs/deeper/time-tampering), [UAC bypass with ms-settings](https://detection.studio/docs/deeper/uac-bypass), [Volt Typhoon living off the land](https://detection.studio/docs/advanced/volt-typhoon), [Vulnerable driver loads](https://detection.studio/docs/deeper/byovd), [Windash switches](https://detection.studio/docs/deeper/windash), [WMI remote execution](https://detection.studio/docs/deeper/wmi-execution).

</details>

## Process access

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 10: a process opens another process and the configuration includes that source, target or access mask |
| Not written when | The configuration has an empty `ProcessAccess` include, as SwiftOnSecurity's does |
| Setting | Sysmon `ProcessAccess` |
| Volume | High without filters, because diagnostic tools open processes repeatedly to query them |

The event marks the open. Any memory read or write that follows is not in the event. `SourceImage` is the process that asked, `TargetImage` is the one it opened, and `GrantedAccess` holds the rights as a hexadecimal mask. In `0x1010`, `0x0010` is `PROCESS_VM_READ` and `0x1000` is `PROCESS_QUERY_LIMITED_INFORMATION`.

Query-only masks such as `0x1000` and `0x1400` make up much of the noise, and sysmon-modular excludes them. A rule that compares whole masks misses other combinations with the same read bit, which [Field availability](https://detection.studio/docs/field-availability) shows how to test.



## Network connections

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 3: a process makes or receives a TCP or UDP connection that the configuration includes |
| Not written when | Sysmon runs on its defaults, which leave network monitoring off |
| Written on | Each end that runs Sysmon, with `Initiated` telling the two apart |
| Setting | Sysmon `NetworkConnect` |
| Volume | High unless filtered by process or port |

`Initiated` is `true` when the local process opened the connection and `false` when it came from the remote side. `Image` is the process that owns the connection, which can differ from the tool the operator ran: SwiftOnSecurity's configuration notes that includes for `bitsadmin.exe` and `nltest.exe` do nothing, because neither program opens its own connections.

`DestinationHostname` comes from a reverse lookup of the address, so it can be empty or name a content delivery network. The event has no `CommandLine` or `ParentImage` unless your pipeline joins them from event 1 on `ProcessGuid`.

Rules that read it: [LOLBin downloads](https://detection.studio/docs/deeper/lolbin-downloads), [Network egress](https://detection.studio/docs/deeper/egress).

## DNS queries

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 22: a process runs a DNS query, whether it succeeds, fails or is answered from cache |
| Not written when | A browser resolves names with its own lookup method, or the host runs Windows 7 or earlier |
| Written on | The host that asked, with the process in `Image` |
| Setting | Sysmon `DnsQuery` |
| Volume | High, mostly web advertising according to SwiftOnSecurity's configuration |

Cached answers count, so event 22 can record a lookup that didn't reach your DNS server. The reverse gap comes from Chrome and Firefox, which can resolve names in ways Sysmon doesn't capture. Turn those methods off through Group Policy.

`QueryName` is the name asked for and `QueryResults` packs every answer into one string, with IPv4 addresses written as `::ffff:192.0.2.10`. A rule on an address needs `contains` instead of an exact match. Resolver or network logs cover the lookups this event misses for [DNS tunnelling](https://detection.studio/docs/deeper/dns-tunnelling).

Rules that read it: [DNS tunnelling](https://detection.studio/docs/deeper/dns-tunnelling).

## Image loads

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 7: a process loads a module, such as a DLL, that the configuration includes |
| Not written when | Sysmon runs on its defaults, or `ImageLoad` is an empty include, as in SwiftOnSecurity's configuration |
| Setting | Sysmon `ImageLoad`, or the `-l` option |
| Volume | High enough to load the host, so scope it by folder or DLL name |

`Image` is the process and `ImageLoaded` is the module. The signature and version fields describe the module, so a signed host process that loads an attacker's DLL shows the DLL's signature.

An unsigned module has `Signed` set to `false`, `Signature` set to `-` and `SignatureStatus` set to `Unavailable`. Sysmon checks signatures asynchronously. [DLL side-loading](https://detection.studio/docs/deeper/dll-sideloading) depends on these fields, so confirm they are filled before you filter on them.

Rules that read it: [DLL sideloading](https://detection.studio/docs/deeper/dll-sideloading), [Office child processes](https://detection.studio/docs/deeper/office-child-processes).

## Driver loads

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 6: Windows loads a driver that no `DriverLoad` exclusion matches |
| Not written when | The signer matches an exclusion, such as `microsoft`, `windows` or `Intel` in SwiftOnSecurity's configuration |
| Setting | Sysmon `DriverLoad` |
| Volume | Low |

The event names no process. It has `ImageLoaded`, `Hashes` and the signature fields, so look for the program that installed the driver in event 1, event 13 or System event 7045.

Signer exclusions cost coverage of [vulnerable drivers](https://detection.studio/docs/deeper/byovd). Microsoft's attestation service signs other vendors' drivers with a Microsoft certificate, so an exclusion on the word `microsoft` can hide them too. Log every load. `Hashes` holds each algorithm you configured in one string, so match it with `contains`.

Rules that read it: [Vulnerable driver loads](https://detection.studio/docs/deeper/byovd).

## File creation

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 11: a process creates a file or overwrites an existing one, in a path the configuration includes |
| Not written when | Antivirus acts on the file before Sysmon sees the write, or no `FileCreate` include matches the path |
| Setting | Sysmon `FileCreate` |
| Volume | High without path filters |

An overwrite keeps the file's original creation time. In SigmaHQ's test event for a replaced `wsl.exe`, `UtcTime` is May 2026 and `CreationUtcTime` is December 2025. A gap between the two separates a replaced file from a new one.

`Image` is the process that wrote the file, and the event has no `CommandLine` or `ParentImage` by default. SwiftOnSecurity's configuration warns that other file system filter drivers can make one write appear twice, so don't count events as files. In Defender for Endpoint, `DeviceFileEvents` also covers file modification.

Rules that read it: [ISO and LNK delivery](https://detection.studio/docs/deeper/iso-lnk-delivery), [Registry hive dumps](https://detection.studio/docs/deeper/hive-dumps).

## File renames

| Property | Detail |
| --- | --- |
| Written when | A process renames a file on a host whose EDR records renames, because Sysmon has no file rename event |
| Not written when | Sysmon is the only sensor, whose event 14 covers registry renames alone |
| Setting | An EDR sensor, or an ETW collector on `Microsoft-Windows-Kernel-File` with `KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH` |

SigmaHQ wrote its `file_rename` rules for Event Tracing for Windows (ETW), with the old name in `SourceFilename` and the new one in `TargetFilename`. The provider's rename event carries a single `FilePath` in the [Windows 10 manifest](https://github.com/repnz/etw-providers-docs/blob/master/Manifests-Win10-17134/Microsoft-Windows-Kernel-File.xml), so the collector has to add the other name.

Defender for Endpoint puts the old name in `PreviousFileName` on `DeviceFileEvents`. On a fleet that only has Sysmon, a rule such as the one for [NTSVCS lateral movement](https://detection.studio/docs/advanced/ntsvcs-lateral-movement) converts without an event ID and matches nothing.

Rules that read it: [Service creation over ntsvcs](https://detection.studio/docs/advanced/ntsvcs-lateral-movement).

## Registry values

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 13: a process sets a registry value under a path the configuration includes |
| Not written when | A key is created or a key or value deleted (event 12), or either is renamed (event 14) |
| Setting | Sysmon `RegistryEvent`, one tag for events 12, 13 and 14 |
| Volume | High. Windows writes hundreds or thousands of keys a minute, so configurations include chosen paths |

`TargetObject` is the key path with the value name on the end. Sysmon runs as a service and has no `HKCU`, so a user's hive appears as `HKU\<SID>\...` and their classes as `HKU\<SID>_Classes\...`, while `ControlSet001` is written as `CurrentControlSet`.

`Details` depends on the value type. Microsoft documents it for `DWORD` and `QWORD` alone, but SigmaHQ's recorded events also show strings in full, with a number written as `DWORD (0x00000001)`, an empty string as `(Empty)` and any binary data replaced by the text `Binary Data`. A rule on the content of a binary value can't match. [Run keys](https://detection.studio/docs/deeper/run-keys) shows a rule that reads both fields.

Rules that read it: [Accessibility feature backdoors](https://detection.studio/docs/deeper/accessibility-features), [ClickFix and fake CAPTCHAs](https://detection.studio/docs/deeper/clickfix), [COM hijacking](https://detection.studio/docs/deeper/com-hijacking), [NTP hijacking and time providers](https://detection.studio/docs/deeper/ntp-hijacking), [Run keys](https://detection.studio/docs/deeper/run-keys), [UAC bypass with ms-settings](https://detection.studio/docs/deeper/uac-bypass).

## Named pipes

| Property | Detail |
| --- | --- |
| Written when | Sysmon event 17 when a process creates a named pipe, and event 18 when a client connects to one |
| Not written when | The pipe name is missing from an include list, such as SwiftOnSecurity's list of known tool names |
| Setting | Sysmon `PipeEvent`, one tag for both events |

The `pipe_created` category converts to both event IDs, so a rule on `PipeName` alone matches connections as well as creations. Add `EventType: CreatePipe` when only the creating process matters.

`PipeName` starts with a backslash and leaves out the `\\.\pipe` prefix, as in `\postex_a1b2`. An include list only records names somebody already knew, which defeats a hunt for renamed [Cobalt Strike pipes](https://detection.studio/docs/deeper/named-pipes).

Rules that read it: [C2 named pipes](https://detection.studio/docs/deeper/named-pipes).

## WMI subscriptions

| Property | Detail |
| --- | --- |
| Written when | Sysmon events 19, 20 and 21: a WMI event filter, a consumer, or the binding between them is registered |
| Not written when | The consumer is a class other than script or command line, according to sysmon-modular's notes |
| Setting | Sysmon `WmiEvent`, one tag for all three |

The events record the registration, and the payload's later runs appear only as process creation. `Operation` separates `Created` from `Deleted`, so a rule without it also alerts on removal.

Event 19 has the query, event 20 the command or script in `Destination`, and event 21 the names that link the two. Sysmon wraps values such as `Name` and `Query` in double quotes, which breaks an exact match written without them. SwiftOnSecurity's configuration logs all three without exclusions. [WMI event subscriptions](https://detection.studio/docs/deeper/wmi-subscriptions) builds the rule on event 20.

Rules that read it: [WMI event subscriptions](https://detection.studio/docs/deeper/wmi-subscriptions).

## References

- [Microsoft: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft: 4688, a new process has been created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [Microsoft: DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft: Attestation signing for drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation)
- [SwiftOnSecurity: sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config/blob/master/sysmonconfig-export.xml)
- [Olaf Hartong: sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [SigmaHQ: Suspicious Appended Extension](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_rename/file_rename_win_ransomware.yml)
