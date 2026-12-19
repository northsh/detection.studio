---
icon: hunt
title: Shadow copy deletion
description: Catch the recovery wipe that ransomware runs minutes before it encrypts, whichever tool it uses.
badges: ["T1490", "ransomware", "vssadmin", "filters"]
attack: ["T1490"]
---

> [!TIP] Do this
> 1. Alert on the verbs, `shadow` with `delete`, from every tool that can do it: `vssadmin`, `wmic`, `diskshadow` and PowerShell.
> 2. Add `wbadmin delete catalog` and `bcdedit ... recoveryenabled no` to the same rule, and page on it at `high`.
> 3. Exclude your backup agent by parent path and by single-snapshot deletes in a [filter file](/docs/pipelines/filters).

## The ransomware precursor

Before encrypting, most ransomware deletes local snapshots, the backup catalog and the recovery environment, so the victim cannot roll back. These commands run on every host the payload reaches, often from a script pushed out in the same minute, and they run before the encryption does. That ordering makes this rule one of your last reliable chances to isolate hosts while there is still something to save. The commands below come from [Atomic Red Team T1490](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1490/T1490.yaml).

| Tool | Command line |
| --- | --- |
| vssadmin | `vssadmin.exe delete shadows /all /quiet` |
| wmic | `wmic.exe shadowcopy delete` |
| PowerShell | `Get-WmiObject Win32_Shadowcopy \| ForEach-Object {$_.Delete();}` |
| wbadmin | `wbadmin delete catalog -quiet` |
| bcdedit | `bcdedit.exe /set {default} recoveryenabled no` |
| vssadmin | `vssadmin resize shadowstorage /For=C: /On=C: /MaxSize=20%`, which shrinks storage until Windows drops old snapshots |

## Common rule failures

If you're writing this rule for the first time, you'll probably copy the famous `vssadmin` line from a ransomware report and stop there.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-10"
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

Three of the four wipes pass unseen, because ransomware families use whichever tool their authors prefer. Before reading on, try to cover `wmic`, PowerShell and `bcdedit` while keeping `vssadmin list shadows` quiet.

## How to fix it

The fix follows SigmaHQ's [Shadow Copies Deletion Using Operating Systems Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml) and adds the `bcdedit` half of [Boot Configuration Tampering](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_bcdedit_boot_conf_tamper.yml). Rather than listing each tool's syntax, it matches two words, `shadow` and `delete`, in any order, because `delete shadows`, `shadowcopy delete` and `Win32_Shadowcopy ... Delete()` all contain both. The values carry no switch character, so `/all`, `-all` and the dash variants on the [windash page](/docs/deeper/windash) all match without the modifier.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-41"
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

The false positives come from backup products, which create a snapshot, read from it and delete it afterwards, and a well-written one deletes the snapshot it made by ID. The filter allows that pattern and nothing wider, so an attacker who abuses the agent's remote execution feature to run `/all` still pages. You should check how your own backup product deletes before you write the filter, and if it calls `/all`, push the vendor to change it before you allowlist it.

## Severity and deployment

You should run this rule at `high` on every Windows host and route it to whoever on your team can isolate a host within minutes. Outside backup agents it fires a few times a week at most, and a single hit on two hosts in the same minute is an incident. The gap is ransomware that deletes snapshots through COM calls from its own process. It starts no `vssadmin` or `wmic`, so this rule cannot see it, and you need the ransomware protection in your endpoint product switched on to cover that case.

Shadow copies are also a read path, because an operator who creates one can copy the locked SAM, SYSTEM and SECURITY hives out of it. [Registry hive dumps](/docs/deeper/hive-dumps) covers that route.

## References

- [SigmaHQ: Shadow Copies Deletion Using Operating Systems Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml)
- [SigmaHQ: Boot Configuration Tampering Via Bcdedit.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_bcdedit_boot_conf_tamper.yml)
- [SigmaHQ: Windows Backup Deleted Via Wbadmin.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wbadmin_delete_backups.yml)
- [Atomic Red Team: T1490](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1490/T1490.yaml)
- [ATT&CK T1490: Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
