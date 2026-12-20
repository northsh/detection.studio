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

## Events tampering leaves behind

An intruder who wants to run a payload on a host with Microsoft Defender has two easy options, turning off real-time protection or excluding the folder the payload is in. Most do it through PowerShell, because it takes one line and administrator rights, but registry edits, Group Policy and WMI reach the same settings without a command line. That split is why you'll end this page with two rules, one for the command and one for the setting change itself.

| Source | What you see | Who did it |
| --- | --- | --- |
| Process creation (Sysmon 1, 4688, `DeviceProcessEvents`) | The `powershell.exe` command line | User, parent process |
| Script block logging (4104) | The script text, also inside encoded commands | User |
| Defender operational log, 5001 | Real-time protection is disabled | Nothing useful |
| Defender operational log, 5007 | The registry value that changed, old and new | Nothing useful |

SigmaHQ has a rule for each row, namely [Powershell Defender Disable Scan Feature](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_disable_feature.yml), [Powershell Defender Exclusion](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_exclusion.yml), [Real-time Protection Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_real_time_protection_disabled.yml) and [Exclusions Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_config_change_exclusion_added.yml). This is [T1562.001](https://attack.mitre.org/techniques/T1562/001/).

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

You'll see three of the four events come out wrong. Before reading on, try to make the rule catch the alias and the exclusion without alerting on the administrator who turns protection back on.

## Aliases, prefixes and exclusions

The rule fails because PowerShell gives an attacker four spellings for one switch, and it only knows one of them.

| Spelling | Example |
| --- | --- |
| Full name | `-DisableRealtimeMonitoring $true` |
| Alias | `-drtm 1` |
| Unique prefix | `-DisableRealtime 1` |
| Colon form | `-DisableRealtimeMonitoring:$true` |

The aliases come from SigmaHQ's [script block rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_tamper_windows_defender_set_mp.yml), which lists each alias with `$true` and `1`. Prefixes are harder to list, because PowerShell accepts any prefix that names one parameter, so you're better off with a regex with `[a-z]*` after a short stem, which covers every prefix and the full name at once. You need the value in the regex as well, as `$false` is the administrator turning protection back on.

Exclusions are simpler, because they need no value check. Every `-Exclusion` parameter (`Path`, `Process`, `Extension`, `IpAddress`) opens a hole in the scanner whatever its value, and attackers abbreviate those names too.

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

The filter for the deployment tool checks both the parent and the whole command line, because anyone who controls Configuration Manager can push a script through it, and the last event is that script. If you filtered on the parent alone, you'd hide it.

## Backstop with Defender's own log

However good the regex, encoded commands, registry writes and Group Policy all bypass a command-line rule, so back it with Defender's own log. Defender writes 5001 when real-time protection turns off and 5007 when any setting changes, with the registry path in `NewValue`. Neither event names the user or the process, so the two rules work as a pair, with the Defender events telling you what changed and the process rule telling you who did it.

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

Deploy the process rule at `high` with the filter, and the 5001 and 5007 rule at `high` on servers and `medium` on workstations, where users with local administrator rights toggle settings for their own reasons. You should look at an exclusion added through any route within the hour.

## Hunting tips

The regex above expects `$true` or `1` after the switch, and PowerShell accepts any expression that evaluates to true. Micah Babinski's rule for Vice Society's Defender tampering covers values such as `(0 -eq $false)`, which the selection on this page misses, by turning the check around. It matches `-DisableRealtimeMonitoring` with any value and drops only the script blocks where the value is `$false` or `0`. You should do the same, so an unknown value alerts and only a plain re-enable is excluded.

Tamper protection turns some of these attempts into event 5013 in the same Defender operational log, which records the setting it blocked. SigmaHQ's stable Tamper Protection Trigger rule matches 5013 for real-time, behaviour, IOAV and script scanning values. A blocked change still tells you that someone with administrator rights tried to blind the host, so you should route 5013 at the same severity as a successful 5001.

Exclusion paths tell you a lot about intent. Storm-1175 used encoded PowerShell to [exclude the whole `C:\` drive](https://www.microsoft.com/en-us/security/blog/2026/04/06/storm-1175-focuses-gaze-on-vulnerable-web-facing-assets-in-high-tempo-medusa-ransomware-operations/), and Storm-2570 [excluded `C:\PerfLogs`](https://www.microsoft.com/en-us/security/blog/2026/09/24/beyond-ransomware-tracking-storm-2570-consistent-tradecraft-across-deployments/) before deploying ransomware. A drive root, `C:\PerfLogs`, `C:\Users\Public` or `C:\Windows\Temp` in a 5007 `NewValue` deserves a page on any host. Microsoft's hardening advice in both reports is tenant-wide tamper protection, and the Storm-1175 report pairs it with the `DisableLocalAdminMerge` setting.

Huntress describes a ransomware playbook script that used `Set-MpPreference` to [set Defender's default threat actions to Allow](https://www.huntress.com/blog/why-old-ransomware-playbooks-never-die?setlocale=en). You should match the threat action settings of `Set-MpPreference` as well as its disable switches.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Microsoft Defender Tamper Protection Trigger](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_tamper_protection_trigger.yml) | SigmaHQ/sigma | Event 5013, a change tamper protection blocked (stable) |
| [Windows Defender Configuration Changes](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_suspicious_features_tampering.yml) | SigmaHQ/sigma | Event 5007 for settings this page's rule leaves out, such as `DisableBlockAtFirstSeen` (stable) |
| [Windows Defender Threat Detection Service Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_defender_disabled.yml) | SigmaHQ/sigma | Service Control Manager event 7036 for the Defender service stopping (stable) |
| [Windows Defender Exclusion List Modified](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_windows_defender_exclusions_registry_modified.yml) | SigmaHQ/sigma | Security event 4657 on the exclusions key, which names the process that wrote it |
| [Disable Tamper Protection on Windows Defender](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_disabled_tamper_protection_on_microsoft_defender.yml) | SigmaHQ/sigma | Registry writes that switch tamper protection off |
| [Potential Windows Defender Tampering Via Wmic.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmic_namespace_defender.yml) | SigmaHQ/sigma | `wmic` calls into the Defender WMI namespace, the route around `Set-MpPreference` |
| [Powershell MS Defender Tampering - ScriptBlockLogging](https://github.com/mbabinski/Sigma-Rules/blob/main/2022_ViceSociety_Ransomware/pwsh_ms_defender_tampering_vsociety.yml) | mbabinski/Sigma-Rules | Boolean expressions such as `(0 -eq $false)` passed to `Set-MpPreference` (experimental) |
| [Deleting Windows Defender scheduled tasks](https://github.com/tsale/Sigma_rules/blob/main/MISC/proc_creation_windows_schtasks_win-def-removal.yml) | tsale/Sigma_rules | `schtasks` deleting Defender's own scheduled tasks (experimental) |

## References

- [SigmaHQ: Powershell Defender Disable Scan Feature](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_disable_feature.yml)
- [SigmaHQ: Powershell Defender Exclusion](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_defender_exclusion.yml)
- [SigmaHQ: Tamper Windows Defender, ScriptBlockLogging](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_tamper_windows_defender_set_mp.yml)
- [SigmaHQ: Windows Defender Real-time Protection Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_real_time_protection_disabled.yml)
- [SigmaHQ: Windows Defender Exclusions Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_config_change_exclusion_added.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1562.001: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [Microsoft: Storm-1175 in high-tempo Medusa ransomware operations](https://www.microsoft.com/en-us/security/blog/2026/04/06/storm-1175-focuses-gaze-on-vulnerable-web-facing-assets-in-high-tempo-medusa-ransomware-operations/)
- [Microsoft: Beyond the ransomware, tracking Storm-2570's tradecraft](https://www.microsoft.com/en-us/security/blog/2026/09/24/beyond-ransomware-tracking-storm-2570-consistent-tradecraft-across-deployments/)
- [Microsoft: DEV-0832 (Vice Society) opportunistic ransomware campaigns](https://www.microsoft.com/en-us/security/blog/2022/10/25/dev-0832-vice-society-opportunistic-ransomware-campaigns-impacting-us-education-sector/)
- [Red Canary: Disable or Modify Tools](https://redcanary.com/threat-detection-report/techniques/disable-or-modify-tools/)
- [Huntress: The Commented Kill Chain, Why Old Ransomware Playbooks Never Die](https://www.huntress.com/blog/why-old-ransomware-playbooks-never-die?setlocale=en)
