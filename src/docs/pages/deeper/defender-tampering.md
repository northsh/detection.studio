---
icon: hunt
title: Defender tampering
description: Catch Set-MpPreference switches, exclusions and the Defender events that record the change whatever route made it.
badges: ["Set-MpPreference", "5001", "5007", "filters"]
attack: ["T1562.001"]
---

> [!TIP] Do this
> 1. Match `Set-MpPreference` and `Add-MpPreference` with a regex that covers short aliases, abbreviated parameter names and the colon form, and treat any `-Exclusion` parameter as tampering.
> 2. Back it with events 5001 and 5007 from the Defender operational log, which fire however the setting changed.
> 3. Allow your deployment tool's exclusions in a [filter file](/docs/pipelines/filters) by parent and exact path.

## What tampering leaves behind

An intruder who wants to run a payload on a host with Microsoft Defender turns off real-time protection or excludes the folder the payload sits in. The PowerShell route is the most common, because it needs one line and administrator rights. Registry edits, Group Policy and WMI reach the same settings without a command line.

| Source | What you see | Who did it |
| --- | --- | --- |
| Process creation (Sysmon 1, 4688, `DeviceProcessEvents`) | The `powershell.exe` command line | User, parent process |
| Script block logging (4104) | The script text, also inside encoded commands | User |
| Defender operational log, 5001 | Real-time protection is disabled | Nothing useful |
| Defender operational log, 5007 | The registry value that changed, old and new | Nothing useful |

SigmaHQ covers each row: [Powershell Defender Disable Scan Feature](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_disable_feature.yml), [Powershell Defender Exclusion](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_exclusion.yml), [Real-time Protection Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_real_time_protection_disabled.yml) and [Exclusions Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_config_change_exclusion_added.yml). This is [T1562.001](https://attack.mitre.org/techniques/T1562/001/).

## The obvious rule

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-10"
title: Defender real-time monitoring disabled
logsource:
  product: windows
  category: process_creation
detection:
  selection_cmdlet:
    CommandLine|contains: 'Set-MpPreference'
  selection_switch:
    CommandLine|contains: '-DisableRealtimeMonitoring'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the full parameter name", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $true"},
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the drtm alias", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -drtm 1"},
  {"_expect": true, "_note": "An attacker excludes the public folder before dropping a payload there", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath C:\\Users\\Public"},
  {"_expect": false, "_note": "An administrator turns real-time monitoring back on after a test", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $false"}
]
```

Three of four events are wrong. Before reading on, try to make the rule catch the alias and the exclusion without alerting on the administrator who turns protection back on.

## Aliases, prefixes and exclusions

PowerShell gives an attacker four spellings for one switch, and the rule above knows one of them.

| Spelling | Example |
| --- | --- |
| Full name | `-DisableRealtimeMonitoring $true` |
| Alias | `-drtm 1` |
| Unique prefix | `-DisableRealtime 1` |
| Colon form | `-DisableRealtimeMonitoring:$true` |

The aliases come from SigmaHQ's [script block rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_tamper_windows_defender_set_mp.yml), which lists each alias with `$true` and `1`. PowerShell accepts any prefix that names one parameter, so a regex with `[a-z]*` after a short stem covers the prefix and the full name at once. The value belongs in the regex too, because `$false` is the administrator undoing the change.

Exclusions need no value check. Every `-Exclusion` parameter (`Path`, `Process`, `Extension`, `IpAddress`) is a hole in the scanner, and attackers abbreviate them too.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-15"
title: Defender protection disabled or excluded
id: 5c8e1f47-2a9d-4b36-9e71-0d3a6f8b2c14
logsource:
  product: windows
  category: process_creation
detection:
  selection_cmdlet:
    CommandLine|contains:
      - 'Set-MpPreference'
      - 'Add-MpPreference'
  selection_disable:
    CommandLine|re|i: '-(DisableRealtime[a-z]*|drtm|DisableBehavior[a-z]*|dbm|DisableIOAV[a-z]*|DisableScriptScan[a-z]*|dscrptsc)[ :]+(\$true|1)'
  selection_exclusion:
    CommandLine|contains: '-Exclusion'
  condition: selection_cmdlet and (selection_disable or selection_exclusion)
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the full parameter name", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $true"},
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the drtm alias", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -drtm 1"},
  {"_expect": true, "_note": "An attacker uses a prefix and the colon form to turn off behaviour monitoring", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableBehavior:$true"},
  {"_expect": true, "_note": "An attacker excludes the public folder before dropping a payload there", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath C:\\Users\\Public"},
  {"_expect": false, "_note": "An administrator turns real-time monitoring back on after a test", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $false"},
  {"_expect": false, "_note": "Configuration Manager excludes the Contoso backup agent's data folder", "ParentImage": "C:\\Windows\\CCM\\CcmExec.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath D:\\ContosoBackup\\Data"},
  {"_expect": true, "_note": "An attacker with Configuration Manager access pushes an exclusion for a temp folder", "ParentImage": "C:\\Windows\\CCM\\CcmExec.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath C:\\Windows\\Temp"}
]
```
```yaml filter focus="8-10"
title: Configuration Manager sets the backup exclusion
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 5c8e1f47-2a9d-4b36-9e71-0d3a6f8b2c14 # Defender protection disabled or excluded
  selection:
    ParentImage: 'C:\Windows\CCM\CcmExec.exe'
    CommandLine: 'powershell.exe -c Add-MpPreference -ExclusionPath D:\ContosoBackup\Data'
  condition: not selection
```

All seven events pass. The filter needs both the parent and the whole command line, because anyone who controls Configuration Manager can push a script, and the last event is that script. A filter on the parent alone would hide it.

## Backstop with Defender's own log

Encoded commands, registry writes and Group Policy all bypass the command-line rule. Defender writes 5001 when real-time protection turns off and 5007 when any setting changes, with the registry path in `NewValue`. Neither event names the user or process, so they tell you what changed and the process rules tell you who.

```sigma live targets="splunk,esql@ecs_windows" focus="6-13"
title: Defender protection changed
logsource:
  product: windows
  service: windefend
detection:
  selection_rtp:
    EventID: 5001
  selection_config:
    EventID: 5007
    NewValue|contains:
      - '\Windows Defender\Exclusions\'
      - '\Real-Time Protection\DisableRealtimeMonitoring'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Defender reports that real-time protection is off", "EventID": 5001},
  {"_expect": true, "_note": "Defender records a new path exclusion written through the registry", "EventID": 5007, "NewValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\Public = 0x0"},
  {"_expect": false, "_note": "Defender records a signature update setting change", "EventID": 5007, "NewValue": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\SignatureUpdateInterval = 0x4"}
]
```

The Microsoft Defender XDR pipeline has no table for the Defender operational log, so this block has no Kusto tab.

What would I deploy? The process rule at `high` with the filter, and the 5001 and 5007 rule at `high` on servers and `medium` on workstations, where users with local administrator rights toggle settings. An exclusion through any route deserves a look within the hour.

## References

- [SigmaHQ: Powershell Defender Disable Scan Feature](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_disable_feature.yml)
- [SigmaHQ: Powershell Defender Exclusion](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_exclusion.yml)
- [SigmaHQ: Tamper Windows Defender, ScriptBlockLogging](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_tamper_windows_defender_set_mp.yml)
- [SigmaHQ: Windows Defender Real-time Protection Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_real_time_protection_disabled.yml)
- [SigmaHQ: Windows Defender Exclusions Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_config_change_exclusion_added.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1562.001: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
