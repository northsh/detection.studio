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

## Clearing commands and their events

Attackers clear logs late in an intrusion, when they have what they came for and want to make the response harder, and they turn off auditing early so that the rest of the intrusion is never recorded. Both leave evidence twice, once when the command runs and again in the event log itself, and the table lists both for the common commands.

| Action | Command | Evidence |
| --- | --- | --- |
| Clear a log | `wevtutil cl Security`, `wevtutil clear-log System` | Process creation, then 1102 or 104 |
| Clear or delete with PowerShell | `Clear-EventLog -LogName Security`, `Remove-EventLog` | Process creation or script block, then 1102 or 104 |
| Stop auditing | `auditpol /set /subcategory:"Logon" /success:disable`, `auditpol /clear /y` | Process creation, Security event 4719 |

Windows is good about recording its own clearing. Wiping the Security log writes event 1102 into the fresh, empty Security log, and wiping any other log writes event 104 into the System log, with the cleared log's name in `Channel`. Both come from the `Microsoft-Windows-Eventlog` provider, and SigmaHQ covers them in [Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml) and [Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml) rules.

## The cleared-log events

I would deploy these two rules first. They do not depend on a command line, so they also catch an attacker who calls the clearing API from their own binary, which no process rule will ever see.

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

SigmaHQ's 104 rule excludes the Security, System, PowerShell and Sysmon channels, because a separate SigmaHQ rule covers those. If you deploy only the two rules on this page, drop that exclusion and run them unfiltered. Each event is written after the clear has finished, so the clear itself cannot erase it, and as long as you forward the logs the alert survives.

## The broken process rule

The cleared-log events only help where the log is forwarded, so I would add a process rule for hosts that never ship their System log, and for `auditpol`, which clears nothing. The rule below is a simplified [Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml) plus [Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml).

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

The long verb alerts, but the short one gets through, and the short one is what everybody types. Before reading on, try to fix `selection_wevtutil` so that `wevtutil cl` matches and `wevtutil qe` still does not.

## Short verbs and renamed copies

`wevtutil` accepts every verb in both a long and a short form, so the fixed rule lists `' cl '` as well, with a space on each side the way SigmaHQ writes it. The spaces keep it from matching inside a log name or a path that happens to contain `cl`. While fixing that, the rule also picks up `OriginalFileName`, so a [renamed copy](/docs/deeper/renamed) of `wevtutil.exe` still counts.

The one legitimate source of clearing in this environment is the Contoso image build, which wipes every log before it seals a golden image, and SigmaHQ lists that as a known false positive. The filter keys on the build tool's parent path rather than on anything in the command line, and the last test event shows why. It is an attacker who pastes the build tool's path into their own command line, hoping a text exclusion will let them through.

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

All seven events pass. The filter compares the full parent path, and writing to that path needs administrator rights. I would not apply this filter to the 1102 and 104 rules, though. A cleared log on a production host has no innocent explanation worth trusting, so those two should page someone every time.

## References

- [SigmaHQ: Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml)
- [SigmaHQ: Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml)
- [SigmaHQ: Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml)
- [SigmaHQ: Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1070.001: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
