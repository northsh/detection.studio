---
icon: hunt
title: Registry hive dumps
description: Catch SAM, SYSTEM and SECURITY hives saved with reg.exe or copied out of a shadow copy.
badges: ["T1003.002", "reg.exe", "shadow copies", "filters"]
attack: ["T1003.002", "T1003.004"]
---

> [!TIP] Do this
> 1. Alert on `reg save` or `reg export` of `HKLM\SAM`, `HKLM\SYSTEM` or `HKLM\SECURITY`, with either the short or the long root name, and match `reg.exe` by `OriginalFileName` too.
> 2. In the same rule, alert on any command line that names a `HarddiskVolumeShadowCopy` device and a file under `\config\`.
> 3. Exclude your backup agent by its full parent path in a [filter file](/docs/pipelines/filters).

## Three hives, two routes

The SAM hive holds the local account hashes, SECURITY holds LSA secrets and cached domain logons, and SYSTEM holds the boot key that decrypts both. With all three, an attacker runs Impacket's `secretsdump.py -sam sam.save -system system.save -security security.save LOCAL` on their own machine and never touches LSASS, which matters to them because LSASS access is where most endpoint products watch hardest.

| Route | Command line |
| --- | --- |
| `reg save` | `reg save HKLM\SAM C:\Windows\Temp\sam.save` |
| Long root name | `reg.exe save HKEY_LOCAL_MACHINE\SECURITY sec.hiv` |
| Shadow copy | `copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM C:\Users\Public\s` |

The hive files are locked while Windows runs, so a plain `copy C:\Windows\System32\config\SAM` fails, and the operator either asks the registry to write a copy or reads the file from a snapshot. The snapshot route is the same one used against `ntds.dit`, covered on the [NTDS.dit extraction](/docs/deeper/ntds) page.

## The broken rule

Most first attempts copy one command from a report and key on the SAM hive, since that is the one everybody has heard of.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-9"
title: SAM hive saved with reg.exe
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\reg.exe'
    CommandLine|contains: 'save hklm\sam'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker saves the SAM hive to the Windows temp folder", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg save HKLM\\SAM C:\\Windows\\Temp\\sam.save"},
  {"_expect": true, "_note": "The same attacker saves the SYSTEM hive for the boot key", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg save HKLM\\SYSTEM C:\\Windows\\Temp\\system.save"},
  {"_expect": true, "_note": "An attacker uses the long root name and quotes for the SECURITY hive", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg.exe save \"HKEY_LOCAL_MACHINE\\SECURITY\" C:\\Users\\Public\\sec.hiv /y"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of reg.exe from ProgramData", "Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svc.exe save HKLM\\SAM C:\\ProgramData\\s.dat"},
  {"_expect": true, "_note": "An attacker copies the SAM file out of a shadow copy", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "cmd.exe /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Windows\\System32\\config\\SAM C:\\Users\\Public\\s"},
  {"_expect": false, "_note": "An admin reads a service's start type", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler /v Start"},
  {"_expect": false, "_note": "A packaging script saves an application's settings key", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg save HKLM\\SOFTWARE\\Contoso\\Viewer C:\\Build\\viewer.hiv"}
]
```

One of five dumps alerts. Before reading on, try to catch the SYSTEM and SECURITY saves, the long root name, the renamed binary and the shadow copy, while the query and the application key stay quiet.

## The fixed rule

The fix follows SigmaHQ's [Dumping of Sensitive Hives Via Reg.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_reg_dumping_sensitive_hives.yml) and [Sensitive File Access Via Volume Shadow Copy Backup](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_sensitive_file_access_shadowcopy.yml). It splits the binary, the verb and the hive into separate selections, so the order of words and the root's spelling stop mattering. Matching `OriginalFileName` catches the renamed copy, because Windows reads that name from the file's version resource and renaming the file does not change it.

The hive values end without a trailing backslash on purpose, so `HKLM\SAM` matches whether it is followed by a space, a quote or the end of the line. The cost is that saving a subkey such as `HKLM\SYSTEM\CurrentControlSet` also alerts. SigmaHQ avoids that with a regular expression, and I would accept the extra alert, because nobody saves a SYSTEM subkey to disk in a normal week.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-27"
title: Sensitive registry hive dumped
id: 0c7a5e21-9d4b-4f3e-8a61-2b5f7c9d1e84
logsource:
  product: windows
  category: process_creation
detection:
  selection_reg_img:
    - Image|endswith: '\reg.exe'
    - OriginalFileName: 'reg.exe'
  selection_reg_verb:
    CommandLine|contains:
      - ' save '
      - ' export '
  selection_reg_hive:
    CommandLine|contains:
      - 'hklm\sam'
      - 'hklm\system'
      - 'hklm\security'
      - 'hkey_local_machine\sam'
      - 'hkey_local_machine\system'
      - 'hkey_local_machine\security'
  selection_vss_device:
    CommandLine|contains: 'GLOBALROOT\Device\HarddiskVolumeShadowCopy'
  selection_vss_file:
    CommandLine|contains:
      - '\config\SAM'
      - '\config\SYSTEM'
      - '\config\SECURITY'
  condition: all of selection_reg_* or all of selection_vss_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker saves the SAM hive to the Windows temp folder", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg save HKLM\\SAM C:\\Windows\\Temp\\sam.save"},
  {"_expect": true, "_note": "The same attacker saves the SYSTEM hive for the boot key", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg save HKLM\\SYSTEM C:\\Windows\\Temp\\system.save"},
  {"_expect": true, "_note": "An attacker uses the long root name and quotes for the SECURITY hive", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg.exe save \"HKEY_LOCAL_MACHINE\\SECURITY\" C:\\Users\\Public\\sec.hiv /y"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of reg.exe from ProgramData", "Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svc.exe save HKLM\\SAM C:\\ProgramData\\s.dat"},
  {"_expect": true, "_note": "An attacker copies the SAM file out of a shadow copy", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "cmd.exe /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Windows\\System32\\config\\SAM C:\\Users\\Public\\s"},
  {"_expect": false, "_note": "An admin reads a service's start type", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler /v Start"},
  {"_expect": false, "_note": "A packaging script saves an application's settings key", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "reg save HKLM\\SOFTWARE\\Contoso\\Viewer C:\\Build\\viewer.hiv"},
  {"_expect": false, "_note": "The Contoso backup agent saves the SYSTEM hive for bare-metal restore", "Image": "C:\\Windows\\System32\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\Program Files\\Contoso\\Backup\\cbagent.exe", "CommandLine": "reg.exe save HKLM\\SYSTEM D:\\BMR\\system.hiv /y"}
]
```
```yaml filter focus="8-9"
title: Contoso backup agent saves hives
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 0c7a5e21-9d4b-4f3e-8a61-2b5f7c9d1e84 # Sensitive registry hive dumped
  selection:
    ParentImage: 'C:\Program Files\Contoso\Backup\cbagent.exe'
  condition: not selection
```

All eight events pass. The filter trusts a parent path that only an administrator can write to, and an attacker who already has that right has easier ways to get the hives.

## Routes the rule misses

SigmaHQ's version also lists `ˢave` and `eˣport`, written with Unicode modifier letters. Windows maps some of those characters to plain ASCII before `reg.exe` parses its arguments, so the command still runs while a rule that looks for `save` misses it. If you take the hive selections from this page, add the lookalike verbs from the SigmaHQ rule too.

Impacket's `secretsdump.py` run against a remote host never starts `reg.exe` there. It starts the Remote Registry service if it is stopped, asks it to save the hives into the Windows temp folder, and reads them back over the `ADMIN$` share. On the target that leaves a Remote Registry service start in the System log and a short-lived `.tmp` file, and no process creation event this rule could match. Remote Registry is off by default on Windows 10 and 11, so I would hunt for it starting on workstations and keep this rule for the hands-on-keyboard version, which is still what most intrusion reports describe.

## References

- [SigmaHQ: Dumping of Sensitive Hives Via Reg.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_reg_dumping_sensitive_hives.yml)
- [SigmaHQ: Sensitive File Access Via Volume Shadow Copy Backup](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_sensitive_file_access_shadowcopy.yml)
- [Impacket: secretsdump.py](https://github.com/fortra/impacket/blob/master/examples/secretsdump.py)
- [ATT&CK T1003.002: Security Account Manager](https://attack.mitre.org/techniques/T1003/002/)
