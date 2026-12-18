---
icon: hunt
title: NTDS.dit extraction
description: Catch the three ways attackers copy the Active Directory database off a domain controller.
badges: ["T1003.003", "ntdsutil", "shadow copies", "filters"]
attack: ["T1003.003"]
---

> [!TIP] Do this
> 1. Alert on `ntdsutil` with `ifm` and on any command line that names `\ntds\ntds.dit` or a `HarddiskVolumeShadowCopy` device path.
> 2. Match `ntdsutil` by `OriginalFileName` as well as `Image`, so a renamed copy still fires.
> 3. Exclude your AD backup job by account and output folder in a [filter file](/docs/pipelines/filters).

## Three ways to copy it

`ntds.dit` holds every password hash in the domain. The file is locked while the domain controller runs, so an attacker needs a tool that reads it through a snapshot. Each route leaves a process creation event with a recognisable command line. The commands below come from [Atomic Red Team T1003.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.003/T1003.003.yaml).

| Route | Command line |
| --- | --- |
| Install from media | `ntdsutil "ac i ntds" "ifm" "create full C:\Windows\Temp\x" q q` |
| Shadow copy, then copy | `vssadmin create shadow /for=C:`, then `copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\NTDS.dit ...` |
| esentutl | `esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\Windows\Temp\n.dit` |

`ntdsutil` accepts abbreviated commands, so `ac i ntds` and `activate instance ntds` are the same request. SigmaHQ splits the routes across [NTDS.DIT exfil patterns](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_ntds.yml), [copy from a shadow copy](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_shadowcopy_access.yml) and [esentutl sensitive file copy](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_esentutl_sensitive_file_copy.yml).

## The broken rule

This rule keys on the most famous one-liner. Four events below are real extractions.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-10"
title: NTDS.dit dumped with ntdsutil
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\ntdsutil.exe'
    CommandLine|contains: 'create full'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker dumps the database to a temp folder with ntdsutil install from media", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\jdoe", "CommandLine": "ntdsutil.exe \"ac i ntds\" \"ifm\" \"create full C:\\Windows\\Temp\\x\" q q"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of ntdsutil from the public folder", "Image": "C:\\Users\\Public\\nu.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\jdoe", "CommandLine": "nu.exe \"activate instance ntds\" ifm \"create sysvol full C:\\Users\\Public\\x\" q q"},
  {"_expect": true, "_note": "An attacker copies ntds.dit out of a fresh shadow copy with cmd", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "User": "CONTOSO\\jdoe", "CommandLine": "cmd.exe /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\NTDS\\NTDS.dit C:\\Windows\\Temp\\n.dit"},
  {"_expect": true, "_note": "An attacker copies the locked database with esentutl and its VSS switch", "Image": "C:\\Windows\\System32\\esentutl.exe", "OriginalFileName": "esentutl.exe", "User": "CONTOSO\\jdoe", "CommandLine": "esentutl.exe /y /vss C:\\Windows\\NTDS\\ntds.dit /d C:\\Windows\\Temp\\n.dit"},
  {"_expect": false, "_note": "A domain admin removes a retired domain controller with ntdsutil metadata cleanup", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\adm-alice", "CommandLine": "ntdsutil.exe \"metadata cleanup\" \"remove selected server DC03\" q q"}
]
```

Three extractions slip through. Before reading on, try to cover the renamed binary, the shadow copy path and esentutl without matching the metadata cleanup.

## The fixed rule

The fix matches `ntdsutil` by its PE name, as on the [renamed binaries page](/docs/deeper/renamed), and keys on `ifm`, which every install-from-media dump needs. A second selection matches any process whose command line names the live database path or a shadow copy device. That catches `copy`, `esentutl`, `robocopy` and PowerShell alike, because all of them must name the source file.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-16"
title: NTDS.dit copied from a domain controller
id: c68120ef-adde-4a74-a824-db9845f5c95b
logsource:
  product: windows
  category: process_creation
detection:
  selection_ntdsutil_img:
    - Image|endswith: '\ntdsutil.exe'
    - OriginalFileName: 'ntdsutil.exe'
  selection_ntdsutil_cli:
    CommandLine|contains: 'ifm'
  selection_path:
    CommandLine|contains:
      - '\ntds\ntds.dit'
      - 'GLOBALROOT\Device\HarddiskVolumeShadowCopy'
  condition: all of selection_ntdsutil_* or selection_path
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker dumps the database to a temp folder with ntdsutil install from media", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\jdoe", "CommandLine": "ntdsutil.exe \"ac i ntds\" \"ifm\" \"create full C:\\Windows\\Temp\\x\" q q"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of ntdsutil from the public folder", "Image": "C:\\Users\\Public\\nu.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\jdoe", "CommandLine": "nu.exe \"activate instance ntds\" ifm \"create sysvol full C:\\Users\\Public\\x\" q q"},
  {"_expect": true, "_note": "An attacker copies ntds.dit out of a fresh shadow copy with cmd", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "User": "CONTOSO\\jdoe", "CommandLine": "cmd.exe /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\NTDS\\NTDS.dit C:\\Windows\\Temp\\n.dit"},
  {"_expect": true, "_note": "An attacker copies the locked database with esentutl and its VSS switch", "Image": "C:\\Windows\\System32\\esentutl.exe", "OriginalFileName": "esentutl.exe", "User": "CONTOSO\\jdoe", "CommandLine": "esentutl.exe /y /vss C:\\Windows\\NTDS\\ntds.dit /d C:\\Windows\\Temp\\n.dit"},
  {"_expect": false, "_note": "A domain admin removes a retired domain controller with ntdsutil metadata cleanup", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\adm-alice", "CommandLine": "ntdsutil.exe \"metadata cleanup\" \"remove selected server DC03\" q q"},
  {"_expect": false, "_note": "The nightly AD backup task writes an install from media set to the backup volume", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\svc_adbackup", "CommandLine": "ntdsutil.exe \"ac i ntds\" \"ifm\" \"create sysvol full D:\\IFM\\nightly\" q q"},
  {"_expect": true, "_note": "An attacker who stole the backup account writes the dump to a temp folder", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\svc_adbackup", "CommandLine": "ntdsutil.exe \"ac i ntds\" \"ifm\" \"create full C:\\Windows\\Temp\\x\" q q"}
]
```
```yaml filter focus="8-12"
title: Nightly AD install from media backup
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - c68120ef-adde-4a74-a824-db9845f5c95b # NTDS.dit copied from a domain controller
  selection:
    User: 'CONTOSO\svc_adbackup'
    CommandLine|contains: ' full D:\IFM\'
  condition: not selection
```

All seven events pass. Teams that pre-stage new domain controllers or keep offline AD copies run `ntdsutil ifm` on a schedule, so the filter needs both the account and the output folder. The last event shows why: an attacker holding the backup account still writes somewhere else, unless they read the filter first. Keep the backup volume's ACLs as tight as the domain controller's. The Kusto tab splits `CONTOSO\svc_adbackup` into `AccountName` and `AccountDomain`. The ES|QL tab compares `user.name` with the whole string, so on Elastic write the account without the domain.

## What it misses

An operator who opens `ntdsutil` interactively types `ifm` at a prompt, and the process creation event shows a bare `ntdsutil.exe`. SigmaHQ's [ntdsutil invocation rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_usage.yml) alerts on every run at `medium`. On domain controllers I would deploy both: the rule above to page, and the invocation rule as a low-volume hunting feed, since admins run `ntdsutil` a few times a year. Pair them with [shadow copy creation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_creation.yml) on domain controllers, where nothing else should call `vssadmin create shadow`. Attackers who delete their snapshot afterwards also trip the [shadow copy deletion](/docs/deeper/shadow-copies) rule.

## References

- [SigmaHQ: Suspicious Process Patterns NTDS.DIT Exfil](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_ntds.yml)
- [SigmaHQ: Copy From VolumeShadowCopy Via Cmd.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_shadowcopy_access.yml)
- [SigmaHQ: Copying Sensitive Files with Credential Data](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_esentutl_sensitive_file_copy.yml)
- [SigmaHQ: Suspicious Usage Of Active Directory Diagnostic Tool](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_susp_usage.yml)
- [SigmaHQ: Invocation of Active Directory Diagnostic Tool](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_usage.yml)
- [Atomic Red Team: T1003.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.003/T1003.003.yaml)
- [ATT&CK T1003.003: NTDS](https://attack.mitre.org/techniques/T1003/003/)
