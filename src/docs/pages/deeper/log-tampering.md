---
icon: hunt
title: Log tampering
description: Catch cleared event logs and disabled audit policy from the command line and from the logs themselves.
badges: ["1102", "104", "T1070.001", "filters"]
attack: ["T1070.001", "T1562.002"]
---

> [!TIP] Do this
> 1. Alert on Security event 1102 and System event 104 at high severity. They fire whatever tool cleared the log.
> 2. Add a process rule for `wevtutil`, the PowerShell cmdlets and `auditpol`, with every short form of each switch.
> 3. Exclude your image build in a [filter file](/docs/pipelines/filters) by its full parent path.

## Tampering commands and events

| Action | Command | Evidence |
| --- | --- | --- |
| Clear a log | `wevtutil cl Security`, `wevtutil clear-log System` | Process creation, then 1102 or 104 |
| Clear or delete with PowerShell | `Clear-EventLog -LogName Security`, `Remove-EventLog` | Process creation or script block, then 1102 or 104 |
| Stop auditing | `auditpol /set /subcategory:"Logon" /success:disable`, `auditpol /clear /y` | Process creation, Security event 4719 |

Clearing the Security log writes event 1102 into the fresh Security log. Clearing another log writes event 104 into the System log, with the cleared log's name in `Channel`. Both come from the `Microsoft-Windows-Eventlog` provider, as in SigmaHQ's [Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml) and [Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml) rules.

## The cleared-log events

These two rules need no command line, so they also catch an attacker who calls the API from their own binary.

```sigma live targets="splunk,esql@ecs_windows" focus="6-9"
title: Security event log cleared
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
    Provider_Name: Microsoft-Windows-Eventlog
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the Security log after dumping credentials", "EventID": 1102, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "Security", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "Provider_Name": "Microsoft-Windows-Security-Auditing", "Channel": "Security", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "An administrator changes the audit policy for logon events", "EventID": 4719, "Provider_Name": "Microsoft-Windows-Security-Auditing", "Channel": "Security", "Computer": "ws01.contoso.com"}
]
```

```sigma live targets="splunk,esql@ecs_windows" focus="6-9"
title: Event log cleared
logsource:
  product: windows
  service: system
detection:
  selection:
    EventID: 104
    Provider_Name: Microsoft-Windows-Eventlog
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the PowerShell operational log", "EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "Microsoft-Windows-PowerShell/Operational", "Computer": "ws01.contoso.com"},
  {"_expect": true, "_note": "An attacker clears the System log", "EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "System", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "The service control manager reports a service start", "EventID": 7036, "Provider_Name": "Service Control Manager", "Channel": "System", "Computer": "ws01.contoso.com"}
]
```

SigmaHQ's 104 rule excludes the Security, System, PowerShell and Sysmon channels because a separate rule covers them. If you deploy only these two, drop that exclusion and keep them unfiltered. Each event is written after the clear, so the clear cannot erase it.

## The broken process rule

The process rule catches the attempt even where the log is never forwarded. It is a simplified [Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml) plus [Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml).

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-8"
title: Event log cleared or audit policy disabled
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil:
    Image|endswith: '\wevtutil.exe'
    CommandLine|contains: 'clear-log'
  selection_powershell:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  selection_auditpol:
    Image|endswith: '\auditpol.exe'
    CommandLine|contains:
      - 'disable'
      - 'clear'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the System log with the long wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe clear-log System"},
  {"_expect": true, "_note": "An attacker clears the Security log with the short wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe cl Security"},
  {"_expect": true, "_note": "An attacker clears two logs with a PowerShell cmdlet", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"Clear-EventLog -LogName Security,System\""},
  {"_expect": true, "_note": "An attacker turns off success and failure auditing for logons", "Image": "C:\\Windows\\System32\\auditpol.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "auditpol.exe /set /subcategory:\"Logon\" /success:disable /failure:disable"},
  {"_expect": false, "_note": "An administrator reads the last five Security events", "Image": "C:\\Windows\\System32\\wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe qe Security /c:5 /f:text"}
]
```

The short verb gets through. Before reading on, try to fix `selection_wevtutil` so that `wevtutil cl` matches and `wevtutil qe` still does not.

## The fix

`wevtutil` accepts every verb in a long and a short form, so the rule lists `' cl '` with spaces on both sides, as SigmaHQ does. The spaces stop it from matching inside a log name or path. The fixed rule also matches `OriginalFileName`, so a renamed copy of `wevtutil.exe` still counts.

The Contoso image build clears every log before it seals a golden image, which SigmaHQ lists as a known false positive. The last event is an attacker who puts the build tool's path in the command line.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-13"
title: Event log cleared or audit policy disabled
id: 9d3e5b17-4a2c-4f86-b0e1-2c7a6f8d4e51
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil_img:
    - Image|endswith: '\wevtutil.exe'
    - OriginalFileName: 'wevtutil.exe'
  selection_wevtutil_cli:
    CommandLine|contains:
      - 'clear-log '
      - ' cl '
  selection_powershell:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  selection_auditpol:
    Image|endswith: '\auditpol.exe'
    CommandLine|contains:
      - 'disable'
      - 'clear'
  condition: all of selection_wevtutil_* or selection_powershell or selection_auditpol
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the System log with the long wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe clear-log System"},
  {"_expect": true, "_note": "An attacker clears the Security log with the short wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe cl Security"},
  {"_expect": true, "_note": "An attacker clears two logs with a PowerShell cmdlet", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"Clear-EventLog -LogName Security,System\""},
  {"_expect": true, "_note": "An attacker turns off success and failure auditing for logons", "Image": "C:\\Windows\\System32\\auditpol.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "auditpol.exe /set /subcategory:\"Logon\" /success:disable /failure:disable"},
  {"_expect": false, "_note": "An administrator reads the last five Security events", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe qe Security /c:5 /f:text"},
  {"_expect": false, "_note": "The Contoso image build clears the Application log before sealing a golden image", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Program Files\\Contoso\\ImageBuild\\seal.exe", "CommandLine": "wevtutil.exe cl Application"},
  {"_expect": true, "_note": "An attacker names the image build tool in the command line as a decoy", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe cl Security /bu:\"C:\\Program Files\\Contoso\\ImageBuild\\seal.exe\""}
]
```
```yaml filter focus="8-9"
title: Contoso image build clears logs
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9d3e5b17-4a2c-4f86-b0e1-2c7a6f8d4e51 # Event log cleared or audit policy disabled
  selection:
    ParentImage: 'C:\Program Files\Contoso\ImageBuild\seal.exe'
  condition: not selection
```

All seven events pass. The filter compares the full parent path, which needs administrator rights to write. I would leave the 1102 and 104 rules without this filter: a cleared log on a production host has no innocent parent worth trusting.

## References

- [SigmaHQ: Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml)
- [SigmaHQ: Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml)
- [SigmaHQ: Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml)
- [SigmaHQ: Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1070.001: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
