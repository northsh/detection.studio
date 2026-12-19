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

Attackers clear logs late in an intrusion, when they have what they came for and want to make the response harder, and they turn off auditing early so that the rest of the intrusion is not recorded. Both leave evidence twice, once when the command runs and again in the event log itself, and the table lists both for the common commands.

| Action | Command | Evidence |
| --- | --- | --- |
| Clear a log | `wevtutil cl Security`, `wevtutil clear-log System` | Process creation, then 1102 or 104 |
| Clear or delete with PowerShell | `Clear-EventLog -LogName Security`, `Remove-EventLog` | Process creation or script block, then 1102 or 104 |
| Stop auditing | `auditpol /set /subcategory:"Logon" /success:disable`, `auditpol /clear /y` | Process creation, Security event 4719 |

You can count on Windows to record its own clearing. Wiping the Security log writes event 1102 into the fresh, empty Security log, and wiping any other log writes event 104 into the System log, with the cleared log's name in `Channel`. Both come from the `Microsoft-Windows-Eventlog` provider, and SigmaHQ covers them in [Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml) and [Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml) rules.

<Screenshot src="/images/docs/log-tampering/event-1102.png" alt="Event Viewer showing a Security log with one event, 1102 The audit log was cleared, with the subject account CONTOSO\adm_jdoe on ws01.contoso.com" caption="After a clear, the Security log holds one event, the 1102 (1), and its Subject names the account that ran the clear (2). Event Viewer shows the source as Eventlog, while the XML and your SIEM carry Microsoft-Windows-Eventlog in Provider_Name." />

## The cleared-log events

You should deploy these two rules first. They don't depend on a command line, so they also catch an attacker who calls the clearing API from their own binary, which a process rule cannot see.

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

The cleared-log events only help where you forward the log, so add a process rule for hosts that don't ship their System log, and for `auditpol`, which clears nothing. The rule below is a simplified [Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml) plus [Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml).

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

Say the one legitimate source of clearing in your environment is the Contoso image build, which wipes every log before it seals a golden image, and SigmaHQ lists that as a known false positive. The filter keys on the build tool's parent path rather than on anything in the command line, and the last test event shows why. It is an attacker who pastes the build tool's path into their own command line, hoping a text exclusion will let them through.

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

The filter compares the full parent path, and writing to that path needs administrator rights. You shouldn't apply this filter to the 1102 and 104 rules, though. A cleared log on a production host has no innocent explanation worth trusting, so those two should page you every time.

## Hunting tips

[Phant0m](https://github.com/hlldz/Phant0m) leaves the Event Log service running and kills its threads inside `svchost.exe`, found either by the service tag in each thread's thread environment block (TEB) or by threads that use `wevtsvc.dll`. The service still looks healthy, nothing writes 1102, 104 or the 1100 shutdown event, and the host goes quiet. You'll catch the tool itself with Sysmon event 10, where SigmaHQ's [Suspicious Svchost Process Access](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_svchost_susp_access_request.yml) looks for full access to `svchost.exe` from a call trace with `UNKNOWN` frames. Catch the result with a [silent hosts](/docs/deeper/silent-hosts) rule, since that one fires whatever stopped the logging.

Clearing is loud, and an operator who knows it has quieter options. `wevtutil sl Security /e:false` turns a channel off, `wevtutil sl Security /ms:` with a small size makes new events overwrite old ones, and a `MiniNt` key under `HKLM\SYSTEM\CurrentControlSet\Control` stops the Event Log service writing events after the next reboot. The rule on this page misses all three, as it only looks for `cl` and `clear-log`. SigmaHQ's registry rule for the channel `Enabled` value excludes `wevtutil.exe` to keep manifest installs quiet, so you should add mdecrevoisier's command-line rule for `sl` from the table below instead of relying on the registry event.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Suspicious Svchost Process Access](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_svchost_susp_access_request.yml) | SigmaHQ/sigma | Phant0m-style thread killing in the Event Log service's `svchost.exe` |
| [Important Windows Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_susp_eventlog_cleared.yml) | SigmaHQ/sigma | Event 104 limited to the core channels, quieter than the generic 104 rule |
| [Important Windows Event Auditing Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_disable_event_auditing_critical.yml) | SigmaHQ/sigma | Event 4719 removing auditing for subcategories such as Process Creation and Logon |
| [Event log deactivation or size reduction (command)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-event%20log%20disabled%20or%20size%20reduced%20(command).yaml) | mdecrevoisier/SIGMA-detection-rules | `wevtutil sl` with `/e:false` or `/ms:`, keyed on the 4688 `NewProcessName` field, experimental |
| [Disable Windows Event Logging Via Registry](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_disable_winevt_logging.yml) | SigmaHQ/sigma | A channel's `Enabled` value set to 0 under `WINEVT\Channels` |
| [Disable Security Events Logging Adding Reg Key MiniNt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_event/registry_event_disable_security_events_logging_adding_reg_key_minint.yml) | SigmaHQ/sigma | The `MiniNt` key that stops event logging after a reboot |
| [Potential EventLog File Location Tampering](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_evtx_file_key_tamper.yml) | SigmaHQ/sigma | A channel's `File` value pointed away from the default `.evtx` path |
| [Failed Event Log Clear Via WMI NTEventLogFile ClearEventLog](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/wmi/win_wmi_activity_nteventlogfile_cleareventlog.yml) | SigmaHQ/sigma | A failed clear through the WMI class, logged as event 5858 only when the call errors |

## References

- [SigmaHQ: Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml)
- [SigmaHQ: Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml)
- [SigmaHQ: Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml)
- [SigmaHQ: Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1070.001: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
- [Phant0m: Windows Event Log Killer](https://github.com/hlldz/Phant0m)
- [ired.team: Disabling Windows Event Logs by suspending EventLog service threads](https://ired.team/offensive-security/defense-evasion/disabling-windows-event-logs-by-suspending-eventlog-service-threads)
