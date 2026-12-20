---
icon: windows
title: Service creation over ntsvcs
description: Catch remote service creation that connects to the ntsvcs pipe instead of svcctl, stages the binary under a harmless extension and renames it over WMI.
badges: ["T1021.002", "5145", "7045", "Zeek"]
attack: ["T1021.002", "T1569.002", "T1570"]
---

> [!TIP] Do this
> 1. Add `ntsvcs` next to `svcctl` in every rule that matches the service control pipe by name, and list the pipe aliases on one of your own builds with the `reg query` below.
> 2. If you run Zeek, alert on `CreateService` calls by RPC interface (`endpoint: svcctl`), which doesn't depend on the pipe name.
> 3. Alert on event 7045 when the service binary sits under `C:\Users\`, `C:\ProgramData\` or a `Temp` folder.
> 4. Alert when `WmiPrvSE.exe` renames a file to `.exe`, `.dll` or `.sys`.

## The technique

Jan Kopecký published this lateral movement method on 18 December 2026, without code. It creates a service on the target like PsExec does, and changes three things that detections tend to key on:

| Change | Detail | Rule it gets past |
| --- | --- | --- |
| Pipe name | Opens `\pipe\ntsvcs` instead of `\pipe\svcctl`. Windows lists `svcctl` as an alias of `ntsvcs`, so both reach the Service Control Manager | Rules that match `RelativeTargetName: svcctl` |
| Staged binary | Copies the payload over SMB as `WinRTService.abc`, then renames it to `checkupdate.exe` with `CIM_DataFile.Rename` over DCOM or WinRM | Correlations of an `.exe` written over SMB followed by a service that runs it |
| Timing | Waits about two minutes between steps, through a custom RPC client that also adds unrelated calls | Sequence rules with short windows |

The author reports no Defender for Endpoint alert two hours after the run, while the service creation and the `ntsvcs` access were both logged.

<Flow title="Staged copy, rename, then a service over ntsvcs" :steps="[
  { label: 'Operator host', sub: 'custom RPC client', icon: 'start' },
  { label: 'File copy', sub: 'WinRTService.abc', via: 'SMB', icon: 'database', group: 'Target host' },
  { label: 'Rename', sub: 'to checkupdate.exe', via: 'CIM over DCOM', icon: 'windows', group: 'Target host' },
  { label: 'Service created', sub: 'event 7045', via: 'ntsvcs pipe', icon: 'target', group: 'Target host', accent: true },
]" />

The service step is [remote service creation](/docs/deeper/remote-services). Read that page first if your 7045 rules aren't in place.

## Common rule failures

SigmaHQ's rule for remote service activity watches event 5145 (detailed file share auditing) for writes to the `svcctl` pipe on `IPC$`. Before reading on, check which of the two attacker events below it misses, and why.

```sigma live exercise targets="splunk,esql@ecs_windows,kusto@azure_monitor"
title: Remote Service Activity via SVCCTL Named Pipe
id: 586a8d6b-6bfe-4ad9-9d78-888cd2fe50c3
status: test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName: '\\\\\*\\IPC$'
    RelativeTargetName: svcctl
    AccessList|contains: 'WriteData'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "Impacket psexec opens svcctl from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "svcctl", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": true, "_note": "The custom client opens ntsvcs from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "ntsvcs", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": false, "_note": "A workstation reads the server service pipe to list shares", "EventID": 5145, "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "srvsvc", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile)", "IpAddress": "203.0.113.10", "SubjectUserName": "alice"}
]
```

The rule pins the pipe name, so the `ntsvcs` connection doesn't match. SigmaHQ's catch-all for unusual pipes, [First Time Seen Remote Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_lm_namedpipe.yml), lists `ntsvcs` as a known pipe, so it stays silent too.

## How to fix it

Match both names. The Service Control Manager answers on either, and any other rule that pins `svcctl` has the same gap.

```sigma live targets="splunk,esql@ecs_windows,kusto@azure_monitor" focus="10-13"
title: Remote write to the service control pipe or its alias
id: 2c7e9a41-5d3b-4f86-b1a0-8e6d4c2f7a93
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName: '\\\\\*\\IPC$'
    RelativeTargetName:
      - svcctl
      - ntsvcs
    AccessList|contains: 'WriteData'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "Impacket psexec opens svcctl from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "svcctl", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": true, "_note": "The custom client opens ntsvcs from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "ntsvcs", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": false, "_note": "A workstation reads the server service pipe to list shares", "EventID": 5145, "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "srvsvc", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile)", "IpAddress": "203.0.113.10", "SubjectUserName": "alice"}
]
```

Windows keeps the aliases in the registry. Run this on a build you manage and add every alias of a pipe your rules match by name:

```bash
reg query "HKLM\SYSTEM\CurrentControlSet\Services\Npfs\Aliases"
```

The article shows `ntsvcs REG_MULTI_SZ svcctl` from this key.

### Matching the RPC interface

A rule on the pipe name follows whatever name the client picks. Zeek's `dce_rpc.log` names the RPC interface in `endpoint`, from the interface the client binds to, so a service created over `ntsvcs` still logs `endpoint: svcctl`. This rule follows the `selection_svcctl` part of SigmaHQ's [DCE-RPC remote execution rule](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_dce_rpc_mitre_bzar_execution.yml), narrowed to service creation.

```sigma live targets="splunk,esql@ecs_zeek_beats" focus="8-12"
title: Service created over the network from any pipe
id: 9b4f1e27-6a8c-4d35-a2e9-3c7d5b1f8e46
status: experimental
logsource:
  product: zeek
  service: dce_rpc
detection:
  selection:
    endpoint: svcctl
    operation:
      - CreateServiceA
      - CreateServiceW
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "The custom client calls RCreateServiceA", "id.orig_h": "198.51.100.23", "id.resp_h": "203.0.113.40", "endpoint": "svcctl", "operation": "CreateServiceA"},
  {"_expect": false, "_note": "A monitoring tool queries service status", "id.orig_h": "203.0.113.5", "id.resp_h": "203.0.113.40", "endpoint": "svcctl", "operation": "QueryServiceStatus"}
]
```

Software deployment tools create services the same way. Exclude their source addresses in a [filter file](/docs/pipelines/filters) rather than in the rule.

### Service binaries in user folders

The payload ends up as `C:\Users\Administrator\checkupdate.exe`. The fixed rule on [remote service creation](/docs/deeper/remote-services#matching-the-image-path) looks for shells and for binaries in the Windows folder, and SigmaHQ's [Service Installation in Suspicious Folder](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_folder.yml) checks `\AppData\` and loopback shares. Neither matches a profile root.

```sigma live targets="splunk,esql@ecs_windows,kusto@azure_monitor" focus="10-14"
title: Service binary in a user or shared data folder
id: 4e8a2d63-1f7b-4c94-b5e0-7a3c9d1e6f28
status: experimental
logsource:
  product: windows
  service: system
detection:
  selection:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
    ImagePath|contains:
      - ':\Users\'
      - ':\ProgramData\'
      - ':\PerfLogs\'
      - '\Temp\'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "The renamed payload runs as a service from the administrator's profile", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "WinRTService", "ImagePath": "C:\\Users\\Administrator\\checkupdate.exe", "AccountName": "LocalSystem"},
  {"_expect": false, "_note": "An agent installs its service under Program Files", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "ContosoAgent", "ImagePath": "\"C:\\Program Files\\Contoso\\Agent\\agent.exe\"", "AccountName": "LocalSystem"}
]
```

Some vendors install services under `C:\ProgramData\`. Exclude them by service name and path together in a filter, as the remote services page does for PDQ Deploy.

### Renames by WMI

`CIM_DataFile.Rename` runs inside `WmiPrvSE.exe` on the target, so an endpoint agent that records renames shows `WmiPrvSE.exe` turning a non-executable name into `checkupdate.exe`. Sysmon doesn't log renames, so this needs the file events of an endpoint detection and response (EDR) agent.

```sigma live targets="splunk,esql@ecs_windows" focus="8-17"
title: WMI renames a file to an executable
id: 7d1c5f38-2e9a-4b67-a3d4-6f8e2b9c1a57
status: experimental
logsource:
  product: windows
  category: file_rename
detection:
  selection:
    Image|endswith: '\WmiPrvSE.exe'
    TargetFilename|endswith:
      - '.exe'
      - '.dll'
      - '.sys'
  filter_main_exe:
    SourceFilename|endswith:
      - '.exe'
      - '.dll'
      - '.sys'
  condition: selection and not filter_main_exe
level: high
```
```json events
[
  {"_expect": true, "_note": "CIM_DataFile.Rename turns the staged file into an executable", "Image": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "SourceFilename": "C:\\Users\\Administrator\\WinRTService.abc", "TargetFilename": "C:\\Users\\Administrator\\checkupdate.exe"},
  {"_expect": false, "_note": "A management script renames a log file", "Image": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "SourceFilename": "C:\\ProgramData\\Contoso\\agent.log", "TargetFilename": "C:\\ProgramData\\Contoso\\agent.log.1"}
]
```

The `microsoft_xdr` pipeline for Defender has no mapping for `SourceFilename` and rejects this rule. In Defender the previous name is in `PreviousFileName` on `DeviceFileEvents` rows with `ActionType == "FileRenamed"`. The fallback rename methods leave other traces: `Win32_Process.Create` starts `cmd.exe` under `WmiPrvSE.exe`, which [WMI execution](/docs/deeper/wmi-execution) covers.

## Hunting tips

- Check how your collector stores `AccessList`. Raw event XML holds access codes such as `%%4417` in place of `WriteData`, and a `contains 'WriteData'` then matches nothing. Look at one of your own 5145 events before you trust either rule above.
- Join each 7045 on a server to the 5145 for `svcctl` or `ntsvcs` from the same account within 15 minutes. The source `IpAddress` in 5145 names the operator's host, which 7045 doesn't record.
- Two-minute gaps defeat sequence rules with five-minute windows. Score each step instead and add the scores per host over a few hours, as in [chaining weak signals](/docs/operating-model/scoring#chaining-weak-signals).
- Stack `RelativeTargetName` values in 5145 across your servers for a week. A pipe that only one source address opens is worth a look whatever its name.
- Hunt for `OpenServiceA`, `ChangeServiceConfigA` and `StartServiceA` on the `svcctl` interface as well. NetWitness shows SCShell making those calls to repoint an existing service, so a rule that waits for `CreateServiceW` misses it.

## Lab plan

> [!NOTE] Labs
> This section is the plan for the upcoming Labs runs. Each step records telemetry that the rules above should match, or shows where they fall short.

| Step | Tool or command | Telemetry expected | Rule that should fire |
| --- | --- | --- | --- |
| Baseline | `psexec.py contoso.example.com/labadmin@srv01` | 5145 for `svcctl`, 7045 with a random name in the Windows folder, Zeek `CreateServiceW` | All three pipe rules and the remote services rule |
| List aliases | `reg query "HKLM\SYSTEM\CurrentControlSet\Services\Npfs\Aliases"` on each lab build | None. Record the aliases for the page | None |
| Stage the file | `Copy-Item payload.abc \\srv01\C$\Users\Administrator\` | 5145 on `C$` with `WriteData`, a file create event | None. Record what each agent logs |
| Rename over DCOM | `Invoke-CimMethod` on `CIM_DataFile` with `-MethodName Rename` and a DCOM session | Rename by `WmiPrvSE.exe` in EDR file events | WMI renames a file to an executable |
| Create the service | An RPC client bound to `\pipe\ntsvcs` calling `RCreateServiceW` and `RStartServiceW` | 5145 for `ntsvcs`, 7045 with the profile path, Zeek `endpoint: svcctl` | The fixed pipe rule, the interface rule and the user folder rule. The SigmaHQ rule should stay silent |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Remote Service Activity via SVCCTL Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_svcctl_remote_service.yml) | SigmaHQ/sigma | Writes to `svcctl` on `IPC$`, missing `ntsvcs` (test) |
| [First Time Seen Remote Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_lm_namedpipe.yml) | SigmaHQ/sigma | Pipes outside a known list, which includes `ntsvcs` (test) |
| [Potentially Suspicious DCE-RPC Calls Indicating Remote Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_dce_rpc_mitre_bzar_execution.yml) | SigmaHQ/sigma | Zeek RPC calls that create or start services, schedule tasks or run WMI methods (test) |
| [Service Installation in Suspicious Folder](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_folder.yml) | SigmaHQ/sigma | 7045 with `\AppData\` or a loopback share in the image path (test) |

## References

- [Jan Kopecký: Let's Move it!](https://jankopecky.net/index.php/2026/12/18/lets-move-it/)
- [ATT&CK T1021.002: SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [ATT&CK T1569.002: Service Execution](https://attack.mitre.org/techniques/T1569/002/)
- [ATT&CK T1570: Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/)
- [MITRE BZAR: Bro/Zeek ATT&CK-based analytics and reporting](https://github.com/mitre-attack/bzar)
- [Center for Threat-Informed Defense: Zeek DCE-RPC MITRE BZAR Execution](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/analytics/zeek_dce_rpc)
- [NetWitness: Using the RSA NetWitness Platform to Detect Lateral Movement](https://community.netwitness.com/t5/netwitness-community-blog/using-the-rsa-netwitness-platform-to-detect-lateral-movement/ba-p/521300)
