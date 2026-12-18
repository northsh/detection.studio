---
icon: hunt
title: Binaries that lie
description: Catch renamed system tools by their PE metadata, and fake system processes by their folder and parent.
badges: ["OriginalFileName", "startswith", "contains|all", "filters"]
---

A process name is the one thing an attacker controls for free. They copy `rundll32.exe` to `notepad.exe` to dodge path rules, or name their malware `svchost.exe` so that analysts skim past it. In both cases something else about the process gives the lie away: the metadata compiled into the file, the folder it runs from, or the parent that started it.

> [!TIP] Do this
> 1. Identify built-in tools with `- Image|endswith: '\rundll32.exe'` or `- OriginalFileName: 'RUNDLL32.EXE'` as a list of alternatives.
> 2. Check system process names against exact folders with `startswith` and exact parents, never `contains`.
> 3. Put exclusions in a [filter file](/docs/pipelines#filters-for-exclusions) keyed on a full path in `C:\Program Files` and the parent. Never exclude a renamed Microsoft binary by hash.

## What a rename keeps

Every Windows executable carries a version resource with the `OriginalFileName` the developer gave it. Renaming the file changes its path and nothing else. [Sysmon](/docs/sources) event 1 records the resource in `OriginalFileName`, and the [pipeline](/docs/pipelines) maps it to each backend's column. Windows Security event 4688 does not record it, so these rules need Sysmon or an EDR.

| Field | Value for `rundll32.exe` | Changes when renamed? |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\rundll32.exe` | Yes |
| `OriginalFileName` | `RUNDLL32.EXE` | No |
| `Hashes` | Differs per Windows build | No |

Editing the resource breaks the Microsoft signature, so the attacker has to pick between two things that are each easy to detect. For the attacker's own tools the resource is worthless, because they control it.

> [!FIELD] Microsoft, 2021
> In the [Solorigate second-stage analysis](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/), the attackers' tools were always renamed and placed in folders that mimicked existing software. AdFind ran as `SearchIndex.exe`, `sqlceip.exe` and `csrss.exe`, and the custom loaders carried version information copied from legitimate Windows files. Trust the version resource only for a file whose signature you also trust.

## Dumping LSASS with comsvcs

`comsvcs.dll` exports `MiniDumpW`, which attackers call through `rundll32.exe` to dump `lsass.exe` ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)). `MiniDumpW` is also export ordinal 24, so `#24` does the same job.

```bash
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Windows\Temp\out.dmp full
```

The rule below matches the textbook form. The events add the ordinal form, a renamed `rundll32.exe` and two harmless calls.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="6-12"
title: LSASS dump via comsvcs.dll
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: '\rundll32.exe'
  selection_cli:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'MiniDump'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by name to dump a process to disk", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by ordinal #24 to avoid the function name", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, #24 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "A cmd session starts rundll32 renamed as notepad.exe in the Public folder", "Image": "C:\\Users\\Public\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "notepad.exe comsvcs.dll MiniDump 624 C:\\Users\\Public\\n.dmp full"},
  {"_expect": false, "_note": "A user opens the display settings through rundll32 and shell32", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "The real rundll32 registers comsvcs.dll as a COM server, with no dump", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll,DllRegisterServer"}
]
```

The ordinal and the renamed copy get through. Before reading on, try to fix both gaps in the editor. The copy needs a second way to recognise `rundll32`, and the ordinal needs a second way to recognise the export.

## Matching the original name

A selection written as a list of maps matches when any map does, so `selection_img` accepts the path or the original name. On the command line, `contains|all` requires `comsvcs` and `full`, and a second `contains` list accepts the function name or any ordinal form from SigmaHQ's [Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml). `#65560` wraps around the 16-bit ordinal space back to 24.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="6-19"
title: LSASS dump via comsvcs.dll
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'full'
    CommandLine|contains:
      - 'MiniDump'
      - '#24'
      - '#+24'
      - '#-'
      - '#65560'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by name to dump a process to disk", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by ordinal #24 to avoid the function name", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, #24 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "A cmd session starts rundll32 renamed as notepad.exe in the Public folder", "Image": "C:\\Users\\Public\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "notepad.exe comsvcs.dll MiniDump 624 C:\\Users\\Public\\n.dmp full"},
  {"_expect": true, "_note": "An attacker passes ordinal #65560, which wraps around to MiniDump's #24", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32 comsvcs.dll #65560 624 C:\\Windows\\Temp\\a.bin full"},
  {"_expect": false, "_note": "A user opens the display settings through rundll32 and shell32", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "The real rundll32 registers comsvcs.dll as a COM server, with no dump", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll,DllRegisterServer"}
]
```

All six events pass. In the Defender tab, `OriginalFileName` became `ProcessVersionInfoOriginalFileName`. The SigmaHQ rule is broader and is the one to run in production. This version shows why each part is there.

## Catching the rename itself

A broader rule fires on the rename whatever comes next: the original name says `RUNDLL32.EXE` and the path does not end in `rundll32.exe`. SigmaHQ's [Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml) does this for about twenty tools.

A Contoso support tool ships `rundll32.exe` as `contoso-helper.exe`. Its hash equals the real `rundll32.exe`, so a hash exclusion would also exclude every attacker who copies the same file. The filter pins the exact path and parent instead.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-18"
title: Renamed system binary
id: 8e3c5a17-2b4d-4f6e-a1c9-0d2e3f4a5b6c
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    OriginalFileName:
      - 'RUNDLL32.EXE'
      - 'CertUtil.exe'
      - 'PowerShell.EXE'
      - 'Cmd.Exe'
  filter_main_names:
    Image|endswith:
      - '\rundll32.exe'
      - '\certutil.exe'
      - '\powershell.exe'
      - '\cmd.exe'
  condition: selection and not filter_main_names
level: high
```
```json events
[
  {"_expect": true, "_note": "A cmd session starts rundll32 renamed as notepad.exe in the Public folder", "Image": "C:\\Users\\Public\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "A script run by wscript starts PowerShell renamed as update.exe", "Image": "C:\\ProgramData\\svc\\update.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\Windows\\System32\\wscript.exe"},
  {"_expect": false, "_note": "A user starts the real rundll32 from System32 through Explorer", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "A service host starts the real rundll32, logged with an upper-case path", "Image": "C:\\WINDOWS\\SYSTEM32\\RUNDLL32.EXE", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\System32\\svchost.exe"},
  {"_expect": false, "_note": "The Contoso support tool runs its own renamed copy of rundll32", "Image": "C:\\Program Files\\Contoso\\Support\\contoso-helper.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Program Files\\Contoso\\Support\\contoso-support.exe"},
  {"_expect": true, "_note": "A cmd session starts a rundll32 copy named contoso-helper.exe from a Temp folder", "Image": "C:\\Users\\alice\\AppData\\Local\\Temp\\contoso-helper.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe"}
]
```
```yaml filter focus="9-11"
title: Contoso support tool ships a renamed rundll32
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 8e3c5a17-2b4d-4f6e-a1c9-0d2e3f4a5b6c # Renamed system binary
  selection:
    Image: 'C:\Program Files\Contoso\Support\contoso-helper.exe'
    ParentImage: 'C:\Program Files\Contoso\Support\contoso-support.exe'
  condition: not selection
```

All six events pass, and the same file name in a temp folder still alerts. Sigma ignores case, so the upper-case system path is not a rename. Copy `OriginalFileName` values with the developer's casing anyway, because the [ES|QL](/docs/elastic) query uses `in (...)`, which is case-sensitive on keyword fields. An empty `OriginalFileName` never alerts here, so pair this rule with one for unsigned executables in user-writable folders.

## Fake system processes

Malware named `svchost.exe` or `lsass.exe` ([T1036.005](https://attack.mitre.org/techniques/T1036/005/)) gets the name right and usually the folder or parent wrong. The SANS [Hunt Evil poster](https://www.sans.org/posters/hunt-evil/) lists what normal looks like.

| Process | Expected path | Expected parent |
| --- | --- | --- |
| `smss.exe` | `C:\Windows\System32\` | `System` |
| `wininit.exe` | `C:\Windows\System32\` | `smss.exe`, which then exits |
| `services.exe` | `C:\Windows\System32\` | `wininit.exe` |
| `lsass.exe` | `C:\Windows\System32\` | `wininit.exe` |
| `svchost.exe` | `C:\Windows\System32\` or `C:\Windows\SysWOW64\` | `services.exe` |

The rule below flags `svchost.exe` outside the system folders. Its author excluded any path containing `System32`, and one test event is an attacker who made a `System32` folder in a writable directory.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="9-11"
title: Svchost outside the system folders
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\svchost.exe'
  filter_main_system:
    Image|contains: '\System32\'
  condition: selection and not filter_main_system
level: high
```
```json events
[
  {"_expect": true, "_note": "A cmd session starts a fake svchost.exe from the Windows Temp folder", "Image": "C:\\Windows\\Temp\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "A user launches a fake svchost.exe from their roaming profile", "Image": "C:\\Users\\alice\\AppData\\Roaming\\svchost.exe", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "The service manager starts the real svchost.exe from System32", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": false, "_note": "The service manager starts the 32-bit svchost.exe from SysWOW64", "Image": "C:\\Windows\\SysWOW64\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe from a fake System32 folder in Public", "Image": "C:\\Users\\Public\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"}
]
```

The `SysWOW64` copy alerts and the fake `System32` folder slips through. Before reading on, try to fix the filter so that only the two real folders are excluded.

## Anchoring the path

Anchor the exclusion with `startswith` and list each real folder in full. Passing the check now means writing to `C:\Windows\System32`, which needs administrator rights. SigmaHQ's [Process Masquerading As SvcHost.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml) goes further and compares the two exact paths, which is the better choice when you know every legitimate path.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="9-12"
title: Svchost outside the system folders
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\svchost.exe'
  filter_main_system:
    Image|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Windows\SysWOW64\'
  condition: selection and not filter_main_system
level: high
```
```json events
[
  {"_expect": true, "_note": "A cmd session starts a fake svchost.exe from the Windows Temp folder", "Image": "C:\\Windows\\Temp\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "A user launches a fake svchost.exe from their roaming profile", "Image": "C:\\Users\\alice\\AppData\\Roaming\\svchost.exe", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "The service manager starts the real svchost.exe from System32", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": false, "_note": "The service manager starts the 32-bit svchost.exe from SysWOW64", "Image": "C:\\Windows\\SysWOW64\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe from a fake System32 folder in Public", "Image": "C:\\Users\\Public\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": false, "_note": "The service manager starts the real svchost, logged with a lower-case path", "Image": "c:\\windows\\system32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"}
]
```

All six events pass, including the lower-case path. In ES|QL the query uses `starts_with`, which compares exactly, so read the [Elastic](/docs/elastic) guide before deploying path rules there. Keep the backslash in `endswith: '\svchost.exe'`, or `notsvchost.exe` matches too.

## Checking the parent

An administrator can drop a real `svchost.exe` copy into `System32`, but the genuine service host is only started by `services.exe`. SigmaHQ's [Uncommon Svchost Parent Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.yml) excludes the few other parents seen in practice, such as [Microsoft Defender](/docs/defender)'s `MsMpEng.exe`. The version below trusts any parent ending in `\MsMpEng.exe`.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="10-13"
title: Svchost with an unexpected parent
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\svchost.exe'
  filter_main_services:
    ParentImage: 'C:\Windows\System32\services.exe'
  filter_main_defender:
    ParentImage|endswith: '\MsMpEng.exe'
  condition: selection and not 1 of filter_main_*
level: medium
```
```json events
[
  {"_expect": false, "_note": "The service manager starts svchost.exe with a normal service group", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe", "CommandLine": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe directly, which services.exe would normally do", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "Word starts svchost.exe, which a document should never do", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "CommandLine": "svchost.exe -k LocalService"},
  {"_expect": false, "_note": "Microsoft Defender starts svchost.exe from its real platform folder", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "A fake MsMpEng.exe in the Public folder starts svchost.exe", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Users\\Public\\Windows Defender\\MsMpEng.exe", "CommandLine": "svchost.exe"}
]
```

The fake Defender parent in `C:\Users\Public` gets through. Before reading on, try to tighten `filter_main_defender` to Defender's own folders: `C:\ProgramData\Microsoft\Windows Defender\Platform\` after platform updates, and `C:\Program Files\Windows Defender\` before them.

## Moving Defender to a filter

The Defender exception is a fact about your security product and trips other parent-child rules too, so it belongs in a filter file. The filter anchors the folder with `startswith`, so the version folder can change, and checks the name with `endswith`. Both sit in one selection, so both must hold.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="2,8-9"
title: Svchost with an unexpected parent
id: 2c7e9f41-6a3b-4d5c-8e1f-9a0b1c2d3e4f
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\svchost.exe'
  filter_main_services:
    ParentImage: 'C:\Windows\System32\services.exe'
  condition: selection and not filter_main_services
level: medium
```
```json events
[
  {"_expect": false, "_note": "The service manager starts svchost.exe with a normal service group", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe", "CommandLine": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe directly, which services.exe would normally do", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "Word starts svchost.exe, which a document should never do", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "CommandLine": "svchost.exe -k LocalService"},
  {"_expect": false, "_note": "Microsoft Defender starts svchost.exe from its real platform folder", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "A fake MsMpEng.exe in the Public folder starts svchost.exe", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Users\\Public\\Windows Defender\\MsMpEng.exe", "CommandLine": "svchost.exe"}
]
```
```yaml filter focus="9-13"
title: Microsoft Defender starts system processes
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 2c7e9f41-6a3b-4d5c-8e1f-9a0b1c2d3e4f # Svchost with an unexpected parent
  selection:
    ParentImage|startswith:
      - 'C:\ProgramData\Microsoft\Windows Defender\Platform\'
      - 'C:\Program Files\Windows Defender\'
    ParentImage|endswith: '\MsMpEng.exe'
  condition: not selection
```

All five events pass. Some sources leave `ParentImage` empty, and this rule alerts on those. SigmaHQ adds `filter_main_parent_null` to cut that noise, at the cost of hiding a process whose parent the attacker removed. Choose deliberately which way to fail.

> [!FIELD] Mandiant, 2020
> In the SolarWinds intrusion, the attackers [replaced a legitimate utility](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) with their own, ran it, and restored the original. Their tool had the right name in the right folder, so name and path checks saw nothing. Mandiant's suggested detection looked for SMB sessions that delete, create, execute, delete and create a file in quick succession.

## References

- [SigmaHQ: Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml)
- [SigmaHQ: Potential Defense Evasion Via Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml)
- [SigmaHQ: Potential Defense Evasion Via Binary Rename](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary.yml)
- [SigmaHQ: Suspicious Process Masquerading As SvcHost.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml)
- [SigmaHQ: Uncommon Svchost Parent Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.yml)
- [SigmaHQ: System File Execution Location Anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_system_exe_anomaly.yml)
- [SigmaHQ: Windows Processes Suspicious Parent Directory](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_proc_wrong_parent.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Microsoft: Solorigate second-stage activation, from SUNBURST to TEARDROP and Raindrop](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [Mandiant: SUNBURST and the SolarWinds supply chain](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
- [modexp: MiniDumpWriteDump via COM+ Services DLL](https://modexp.wordpress.com/2019/08/30/minidumpwritedump-via-com-services-dll/)
- [SANS: Hunt Evil poster](https://www.sans.org/posters/hunt-evil/)
- [Sysmon event 1: Process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
- [ATT&CK T1036.003: Rename Legitimate Utilities](https://attack.mitre.org/techniques/T1036/003/)
- [ATT&CK T1036.005: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [ATT&CK T1003.001: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [ATT&CK T1218.011: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
