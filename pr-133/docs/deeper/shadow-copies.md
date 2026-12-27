# Shadow copy deletion

> Catch the recovery wipe that ransomware runs minutes before it encrypts, whichever tool it uses.

Source: https://detection.studio/docs/deeper/shadow-copies

> [!TIP] Do this
> 1. Alert on the verbs, `shadow` with `delete`, from every tool that can do it: `vssadmin`, `wmic`, `diskshadow` and PowerShell.
> 2. Add `wbadmin delete catalog` and `bcdedit ... recoveryenabled no` to the same rule, and page on it at `high`.
> 3. Exclude your backup agent by parent path and by single-snapshot deletes in a [filter file](https://detection.studio/docs/filtering).

## Logs to collect

| Log | Setting |
| --- | --- |
| Windows process creation | [Sysmon](https://detection.studio/docs/coverage/telemetry#sysmon) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/coverage/telemetry#windows-audit-policy). 4688 has no `OriginalFileName`. |

## The ransomware precursor

Before encrypting, most ransomware deletes local snapshots, the backup catalog and the recovery environment, so the victim cannot roll back. These commands run on every host the payload reaches, often from a script pushed out in the same minute, before the encryption does. That ordering makes this rule one of your last reliable chances to isolate hosts while there is still something to save. The commands below come from [Atomic Red Team T1490](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1490/T1490.yaml).

| Tool | Command line |
| --- | --- |
| vssadmin | `vssadmin.exe delete shadows /all /quiet` |
| wmic | `wmic.exe shadowcopy delete` |
| PowerShell | `Get-WmiObject Win32_Shadowcopy \| ForEach-Object {$_.Delete();}` |
| wbadmin | `wbadmin delete catalog -quiet` |
| bcdedit | `bcdedit.exe /set {default} recoveryenabled no` |
| vssadmin | `vssadmin resize shadowstorage /For=C: /On=C: /MaxSize=20%`, which shrinks storage until Windows drops old snapshots |

<Screenshot src="https://detection.studio/images/docs/shadow-copies/previous-versions.png" alt="Two Properties dialogs for a Finance share on FS01, both on the Previous Versions tab. The left one lists four dated versions, the right one says there are no previous versions available" caption="The same share on a file server that takes snapshots twice a day, before the attack (1) and after any command in the table that deletes them (2). The tab shows no error, so an empty list on a server with a snapshot schedule is worth checking." />

## Common rule failures

If you're writing this rule for the first time, you'll probably take the famous `vssadmin` line from a ransomware report and stop there.

```sigma live exercise focus="6-10"
title: Shadow copies deleted
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains: 'delete shadows /all'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Ransomware deletes every snapshot with vssadmin", "Image": "C:\\Windows\\System32\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "vssadmin.exe delete shadows /all /quiet"},
  {"_expect": true, "_note": "Ransomware deletes every snapshot through WMI with wmic", "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "OriginalFileName": "wmic.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wmic.exe shadowcopy delete"},
  {"_expect": true, "_note": "Ransomware deletes snapshots through the WMI class from PowerShell", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}\""},
  {"_expect": true, "_note": "Ransomware turns off Windows Recovery with bcdedit", "Image": "C:\\Windows\\System32\\bcdedit.exe", "OriginalFileName": "bcdedit.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "bcdedit.exe /set {default} recoveryenabled no"},
  {"_expect": false, "_note": "An admin lists the snapshots on a file server", "Image": "C:\\Windows\\System32\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "vssadmin.exe list shadows"}
]
```

Three of the four wipes pass unseen. Ransomware families use whichever tool their authors prefer. Before reading on, try to cover `wmic`, PowerShell and `bcdedit` while keeping `vssadmin list shadows` quiet.

## How to fix it

> [!SUCCESS]- Show the answer
> The fix follows SigmaHQ's [Shadow Copies Deletion Using Operating Systems Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml) and adds the `bcdedit` half of [Boot Configuration Tampering](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_bcdedit_boot_conf_tamper.yml). It matches two words, `shadow` and `delete`, in any order, because `delete shadows`, `shadowcopy delete` and `Win32_Shadowcopy ... Delete()` all contain both. The values carry no switch character, so `/all`, `-all` and the dash variants on the [windash page](https://detection.studio/docs/deeper/windash) all match without the modifier.

```sigma live focus="7-41"
title: Shadow copies or recovery deleted
id: ddee1b4a-97df-419e-b018-cc4c4f2254bc
logsource:
  product: windows
  category: process_creation
detection:
  selection_vss_img:
    - Image|endswith:
        - '\vssadmin.exe'
        - '\wmic.exe'
        - '\diskshadow.exe'
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'VSSADMIN.EXE'
        - 'wmic.exe'
        - 'diskshadow.exe'
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_vss_cli:
    CommandLine|contains|all:
      - 'shadow'
      - 'delete'
  selection_resize_img:
    - Image|endswith: '\vssadmin.exe'
    - OriginalFileName: 'VSSADMIN.EXE'
  selection_resize_cli:
    CommandLine|contains|all:
      - 'resize'
      - 'shadowstorage'
  selection_wb_img:
    - Image|endswith: '\wbadmin.exe'
    - OriginalFileName: 'WBADMIN.EXE'
  selection_wb_cli:
    CommandLine|contains|all:
      - 'delete'
      - 'catalog'
  selection_bcd_img:
    - Image|endswith: '\bcdedit.exe'
    - OriginalFileName: 'bcdedit.exe'
  selection_bcd_cli:
    CommandLine|contains|all:
      - 'recoveryenabled'
      - 'no'
  condition: all of selection_vss_* or all of selection_resize_* or all of selection_wb_* or all of selection_bcd_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Ransomware deletes every snapshot with vssadmin", "Image": "C:\\Windows\\System32\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "vssadmin.exe delete shadows /all /quiet"},
  {"_expect": true, "_note": "Ransomware deletes every snapshot through WMI with wmic", "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "OriginalFileName": "wmic.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wmic.exe shadowcopy delete"},
  {"_expect": true, "_note": "Ransomware deletes snapshots through the WMI class from PowerShell", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}\""},
  {"_expect": true, "_note": "Ransomware turns off Windows Recovery with bcdedit", "Image": "C:\\Windows\\System32\\bcdedit.exe", "OriginalFileName": "bcdedit.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "bcdedit.exe /set {default} recoveryenabled no"},
  {"_expect": true, "_note": "Ransomware deletes the Windows Server Backup catalog", "Image": "C:\\Windows\\System32\\wbadmin.exe", "OriginalFileName": "WBADMIN.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wbadmin delete catalog -quiet"},
  {"_expect": false, "_note": "An admin lists the snapshots on a file server", "Image": "C:\\Windows\\System32\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "vssadmin.exe list shadows"},
  {"_expect": false, "_note": "The Contoso backup agent prunes the one snapshot it took for last night's job", "Image": "C:\\Windows\\System32\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\Program Files\\Contoso\\Backup\\cbagent.exe", "CommandLine": "vssadmin.exe delete shadows /shadow={6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d} /quiet"},
  {"_expect": true, "_note": "Ransomware launched through the backup agent wipes every snapshot", "Image": "C:\\Windows\\System32\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\Program Files\\Contoso\\Backup\\cbagent.exe", "CommandLine": "vssadmin.exe delete shadows /all /quiet"}
]
```
```yaml filter focus="8-13"
title: Contoso backup agent prunes its own snapshot
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - ddee1b4a-97df-419e-b018-cc4c4f2254bc # Shadow copies or recovery deleted
  selection:
    ParentImage: 'C:\Program Files\Contoso\Backup\cbagent.exe'
    CommandLine|contains: '/shadow={'
  condition: not selection
```

The false positives come from backup products, which create a snapshot, read from it and delete it afterwards. A well-written one deletes the snapshot it made by ID, and the filter allows that pattern and nothing wider, so an attacker who abuses the agent's remote execution feature to run `/all` still pages. You should check how your own backup product deletes before you write the filter, and if it calls `/all`, push the vendor to change it before you allowlist it.

## Severity and deployment

You should run this rule at `high` on every Windows host and route it to whoever on your team can isolate a host within minutes. Outside backup agents it fires a few times a week at most, and a single hit on two hosts in the same minute is an incident. The gap is ransomware that deletes snapshots through COM calls from its own process and starts no `vssadmin` or `wmic`, so this rule cannot see it, and your endpoint product's ransomware protection has to cover that case.

Shadow copies are also a read path, because an operator who creates one can copy the locked SAM, SYSTEM and SECURITY hives out of it. [Registry hive dumps](https://detection.studio/docs/deeper/hive-dumps) covers that route.

## Closing the remaining gaps

The fix needs both `shadow` and `delete`, and PowerShell's removal cmdlets contain neither verb. `Get-CimInstance Win32_ShadowCopy | Remove-CimInstance` wipes each snapshot and passes. Elastic's [Volume Shadow Copy Deletion via PowerShell](https://github.com/elastic/detection-rules/blob/main/rules/windows/impact_volume_shadow_copy_deletion_via_powershell.toml) lists the forms to add, `Remove-WmiObject`, `Remove-CimInstance` and their aliases `rwmi` and `rcim`. You should split the verb into its own selection, so `all of selection_vss_*` keeps it tied to the image.

```diff [shadow-copies.yml]
   selection_vss_cli:
-    CommandLine|contains|all:
-      - 'shadow'
-      - 'delete'
+    CommandLine|contains: 'shadow'
+  selection_vss_verb:
+    CommandLine|contains:
+      - 'delete'
+      - 'Remove-CimInstance'
+      - 'Remove-WmiObject'
+      - 'rcim'
+      - 'rwmi'
```

The COM route is harder. ATT&CK lists Diavol deleting snapshots through the `IVssBackupComponents` COM object and its `DeleteSnapshots` method, from inside the ransomware's own process. That leaves no command line, but the process has to load the VSS client library. SigmaHQ's image-load rules for [`vssapi.dll`](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_dll_vssapi_susp_load.yml) and [`vss_ps.dll`](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_dll_vss_ps_susp_load.yml) alert when a binary outside `System32` and `Program Files` loads them. They need Sysmon event 7, which many configurations trim for volume, so check that yours keeps loads of those DLLs.

## Prevention and testing

Any administrator can delete the shadow copies on a host. Keep a backup that the domain's administrators can't reach, on immutable storage or under a separate identity, and test a restore from it.

These [Atomic Red Team tests](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) delete every shadow copy on the host through `vssadmin` and through WMI in PowerShell. Run them on a virtual machine you can throw away. The fixed rule should alert on both.

```powershell
$vssadmin = '43819286-91a9-4369-90ed-d31fb4da2c01'
$wmi = '39a295ca-7059-4a88-86f6-09556c1211e7'
Invoke-AtomicTest T1490 -TestGuids $vssadmin -GetPrereqs
Invoke-AtomicTest T1490 -TestGuids $vssadmin, $wmi
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Windows - Delete Volume Shadow Copies via WMI with PowerShell](https://detection.studio/labs/replay?test=T1490-5) | 5, up to high |
| [Windows - wbadmin Delete Windows Backup Catalog](https://detection.studio/labs/replay?test=T1490-3) | 5, up to high |
| [Windows - Disable Windows Recovery Console Repair](https://detection.studio/labs/replay?test=T1490-4) | 5, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Suspicious Volume Shadow Copy Vssapi.dll Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_dll_vssapi_susp_load.yml) | SigmaHQ/sigma | Ransomware calling the VSS API from its own binary, with no `vssadmin` or `wmic` process |
| [Suspicious Volume Shadow Copy VSS_PS.dll Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_dll_vss_ps_susp_load.yml) | SigmaHQ/sigma | The same idea for the VSS proxy library, with a longer list of Windows processes to exclude |
| [Delete Volume Shadow Copies Via WMI With PowerShell](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_classic/posh_pc_delete_volume_shadow_copies.yml) | SigmaHQ/sigma | `Win32_ShadowCopy` with `Delete()` or `Remove-WmiObject` in the PowerShell classic log, stable |
| [All Backups Deleted Via Wbadmin.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wbadmin_delete_all_backups.yml) | SigmaHQ/sigma | `wbadmin delete ... backup -keepVersions:0`, a backup wipe that the `catalog` match on this page misses |
| [Registry Disable System Restore](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_disable_system_restore.yml) | SigmaHQ/sigma | `DisableSR` or `DisableConfig` set to 1 under the System Restore keys |
| [Windows Recovery Environment Disabled Via Reagentc](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_reagentc_disable_windows_recovery_environment.yml) | SigmaHQ/sigma | `reagentc /disable`, a second way to remove the recovery environment beside `bcdedit`, experimental |
| [VSS backup deletion or resize (command)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-backup%20VSS%20deletion%20or%20resize%20%28command%29.yaml) | mdecrevoisier/SIGMA-detection-rules | The `vssadmin` delete and resize verbs on Security event 4688 field names, for hosts without Sysmon, experimental |

## References

- [SigmaHQ: Shadow Copies Deletion Using Operating Systems Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml)
- [SigmaHQ: Boot Configuration Tampering Via Bcdedit.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_bcdedit_boot_conf_tamper.yml)
- [SigmaHQ: Windows Backup Deleted Via Wbadmin.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wbadmin_delete_backups.yml)
- [Atomic Red Team: T1490](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1490/T1490.yaml)
- [ATT&CK T1490: Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
- [Elastic: Volume Shadow Copy Deletion via PowerShell](https://github.com/elastic/detection-rules/blob/main/rules/windows/impact_volume_shadow_copy_deletion_via_powershell.toml)
- [Fortinet: Stomping Shadow Copies, a second look into deletion methods](https://www.fortinet.com/blog/threat-research/stomping-shadow-copies-a-second-look-into-deletion-methods)
- [Fortinet: Diavol, a new ransomware used by Wizard Spider?](https://www.fortinet.com/blog/threat-research/diavol-new-ransomware-used-by-wizard-spider)
- [VMware: New method of volume shadow backup deletion seen in recent ransomware](https://blogs.vmware.com/security/2022/09/threat-research-new-method-of-volume-shadow-backup-deletion-seen-in-recent-ransomware.html)
