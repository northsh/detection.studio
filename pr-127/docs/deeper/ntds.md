# NTDS.dit extraction

> Catch the three ways attackers copy the Active Directory database off a domain controller.

Source: https://detection.studio/docs/deeper/ntds

> [!TIP] Page summary
> - Alert on `ntdsutil` with `ifm` and on any command line that names `\ntds\ntds.dit` or a `HarddiskVolumeShadowCopy` device path.
> - Match `ntdsutil` by `OriginalFileName` as well as `Image`, so a renamed copy still fires.
> - Exclude your AD backup job by account and output folder in a [filter file](https://detection.studio/docs/filtering).

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `OriginalFileName`. |

## Three ways to copy it

If you're looking for a copy of `ntds.dit` on a running domain controller, start with the tools that read snapshots. Windows keeps the live file locked. It's an early target for attackers with domain admin rights because it contains every password hash in the domain.

Compare the command lines in the process creation events for the three [Atomic Red Team T1003.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.003/T1003.003.yaml) examples below.

| Route | Command line |
| --- | --- |
| Install from media | `ntdsutil "ac i ntds" "ifm" "create full C:\Windows\Temp\x" q q` |
| Shadow copy, then copy | `vssadmin create shadow /for=C:`, then `copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\NTDS.dit ...` |
| esentutl | `esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\Windows\Temp\n.dit` |

`ntdsutil` accepts abbreviated commands, so a rule that matches `activate instance ntds` misses the first row's `ac i ntds`, which is the same request. SigmaHQ splits the three routes across [NTDS.DIT exfil patterns](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_ntds.yml), [copy from a shadow copy](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_shadowcopy_access.yml) and [esentutl sensitive file copy](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_esentutl_sensitive_file_copy.yml).

## Common rule failures

Your first attempt will probably key on `ntdsutil` with `create full`, the most famous one-liner. Four of the events below are real extractions and the fifth is a routine metadata cleanup.

```sigma live exercise focus="6-10"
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

Three of the four extractions don't alert. Before reading on, try to cover the renamed binary, the shadow copy path and esentutl without matching the metadata cleanup.

## How to fix it

> [!SUCCESS]- Show the answer
> The fix matches `ntdsutil` by its PE name as well, as on the [renamed binaries page](https://detection.studio/docs/deeper/renamed). It also keys on `ifm`, which every install-from-media dump needs however it is abbreviated. For the other two routes, you're better off skipping the chase after each copy tool. Add a second selection that matches any process whose command line names the live database path or a shadow copy device. That catches `copy`, `esentutl`, `robocopy` and PowerShell alike. Every one of them has to name the source file.

```sigma live focus="7-16"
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

If your team pre-stages new domain controllers or keeps offline AD copies, you may recognise the scheduled `ntdsutil ifm` backup. The filter checks where the job writes its output as well as which account it uses.

Look at the last event. Someone using the stolen backup account writes the dump to a different folder, so the rule still matches. Someone who has read the filter might choose the approved folder too. Keep the backup volume's ACLs as tight as the domain controller's.

Check the account field in the converted filter before you deploy. It differs per backend. The Defender tab splits `CONTOSO\svc_adbackup` into `AccountName` and `AccountDomain`, while the ES|QL tab compares `user.name` with the whole string, so on Elastic you should write the account without the domain.

## Gaps in the rule

An operator who opens `ntdsutil` interactively and types `ifm` at its prompt gets past this rule. The process creation event shows a bare `ntdsutil.exe` with no arguments. SigmaHQ's [ntdsutil invocation rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_usage.yml) covers that by alerting on every run at `medium`. `copy` is built into `cmd.exe`, so typed at an open prompt it starts no process to log. On domain controllers, deploy both, the rule above to page and the invocation rule as a low-volume hunting feed, because admins only run `ntdsutil` a few times a year. Pair them with [shadow copy creation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_creation.yml) on domain controllers, where nothing else should call `vssadmin create shadow`. Attackers who delete their snapshot afterwards also trip the [shadow copy deletion](https://detection.studio/docs/deeper/shadow-copies) rule.

On your member servers and workstations, the equivalent prize is the local SAM database, which an operator copies with `reg save` or from a shadow copy.

- [Registry hive dumps](https://detection.studio/docs/deeper/hive-dumps): Both routes to the local SAM database.

## Hunting tips

The interactive `ntdsutil` session in the previous section still writes to the Application log. The ESENT database engine logs event 325 when it creates a new database, with the path in the event data, so an install from media run shows the new `ntds.dit` location even when the command line is bare. SigmaHQ's [Dump Ntds.dit To Suspicious Location](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/application/esent/win_esent_ntdsutil_abuse_susp_location.yml) keys on 325 with a temp or user folder in the path. Check that your forwarding collects the Application log from domain controllers. A Security-only subscription misses it.

A copied `ntds.dit` is useless without the boot key in the `SYSTEM` hive, which encrypts the secret attributes. The [DSInternals `Get-ADDBAccount` examples](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBAccount.md) read the key from an IFM set's `registry\SYSTEM` file. Install from media copies the hive for the attacker, but the shadow copy and `esentutl` routes need a second copy of `\Windows\System32\config\SYSTEM`. Correlate this rule with [registry hive dumps](https://detection.studio/docs/deeper/hive-dumps) on the same domain controller within a few minutes, and you'll see both halves of the theft in one incident.

## Prevention and testing

Protect backup servers, hypervisor administrators and the storage that holds virtual machine snapshots like the domain controllers they copy. Each of them can read `ntds.dit` without running a command this rule detects.

Of these two [Atomic Red Team tests](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand), the fixed rule should alert on the first, which dumps the database with `ntdsutil`. The second only creates a shadow copy with `vssadmin`, which the rule ignores on purpose. Backups do the same. Run both on a lab domain controller.

```powershell
$ntdsutil = '2364e33d-ceab-4641-8468-bfb1d7cc2723'
$vssadmin = 'dcebead7-6c28-4b4b-bf3c-79deb1b1fc7f'
Invoke-AtomicTest T1003.003 -TestGuids $ntdsutil
Invoke-AtomicTest T1003.003 -TestGuids $vssadmin
Invoke-AtomicTest T1003.003 -TestGuids $ntdsutil -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Dump Active Directory Database with NTDSUtil](https://detection.studio/labs/replay?test=T1003.003-3) | 1, up to medium |
| [Create Volume Shadow Copy with vssadmin](https://detection.studio/labs/replay?test=T1003.003-1) | 1, up to medium |
| [Create Volume Shadow Copy with diskshadow](https://detection.studio/labs/replay?test=T1003.003-9) | 1, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Dump Ntds.dit To Suspicious Location](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/application/esent/win_esent_ntdsutil_abuse_susp_location.yml) | SigmaHQ/sigma | ESENT event 325 creating `ntds.dit` in a temp, public or user folder, which catches interactive `ntdsutil` |
| [Ntdsutil Abuse](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/application/esent/win_esent_ntdsutil_abuse.yml) | SigmaHQ/sigma | Any ESENT 216, 325, 326 or 327 event naming `ntds.dit`, broader and noisier |
| [Sensitive File Dump Via Wbadmin.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wbadmin_dump_sensitive_files.yml) | SigmaHQ/sigma | A fourth route, `wbadmin start backup` naming `NTDS.dit` or the registry hives |
| [VolumeShadowCopy Symlink Creation Via Mklink](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_mklink_shadow_copies_access_symlink.yml) | SigmaHQ/sigma | `mklink` exposing a shadow copy as a folder, which skips the `GLOBALROOT` path, stable |
| [NTDS.DIT Creation By Uncommon Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_ntds_dit_uncommon_process.yml) | SigmaHQ/sigma | A file named `ntds.dit` written by a shell, script host or binary in a user-writable folder |
| [Suspicious Get-ADDBAccount Usage](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_module/posh_pm_get_addbaccount.yml) | SigmaHQ/sigma | DSInternals reading a copied database with a boot key, from PowerShell module logs |
| [NTDSutil Pulling of NTDS.dit File](https://github.com/mbabinski/Sigma-Rules/blob/main/2022_ViceSociety_Ransomware/win_ntdsutil_credential_theft_vsociety.yml) | mbabinski/Sigma-Rules | `ntdsutil` with `create` or `full` from Vice Society cases, experimental and image-name only |
| [NTDS.dit Extraction via wbadmin.exe](https://github.com/dcrowder252/threat-hunting-detections/blob/main/intel-hunts/bumblebee-adaptixc2-akira/intel_ntds_extraction_wbadmin.yml) | dcrowder252/threat-hunting-detections | The `wbadmin` route from a BumbleBee to Akira intrusion, experimental |

## References

- [SigmaHQ: Suspicious Process Patterns NTDS.DIT Exfil](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_ntds.yml)
- [SigmaHQ: Copy From VolumeShadowCopy Via Cmd.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_shadowcopy_access.yml)
- [SigmaHQ: Copying Sensitive Files with Credential Data](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_esentutl_sensitive_file_copy.yml)
- [SigmaHQ: Suspicious Usage Of Active Directory Diagnostic Tool](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_susp_usage.yml)
- [SigmaHQ: Invocation of Active Directory Diagnostic Tool](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_usage.yml)
- [Atomic Red Team: T1003.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.003/T1003.003.yaml)
- [ATT&CK T1003.003: NTDS](https://attack.mitre.org/techniques/T1003/003/)
- [DSInternals: Get-ADDBAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBAccount.md)
- [Microsoft Security: How cyberattackers exploit domain controllers using ransomware](https://www.microsoft.com/en-us/security/blog/2025/04/09/how-cyberattackers-exploit-domain-controllers-using-ransomware)
