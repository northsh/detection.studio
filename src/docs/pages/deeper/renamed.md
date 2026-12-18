---
icon: hunt
title: Renamed binaries
description: Catch renamed system tools by the original file name compiled into them.
badges: ["OriginalFileName", "contains|all", "filters"]
attack: ["T1036.003"]
---

Copying `rundll32.exe` to `notepad.exe` is enough to get past every rule keyed on the image path, which is why attackers do it so often. The rename only changes the path, though. The version resource compiled into the file still says `RUNDLL32.EXE`, and that is the field this page builds on.

> [!TIP] Do this
> 1. Identify built-in tools with `- Image|endswith: '\rundll32.exe'` or `- OriginalFileName: 'RUNDLL32.EXE'` as a list of alternatives.
> 2. Exclude a vendor's renamed copy in a [filter file](/docs/pipelines/filters) keyed on its full path. Never exclude a renamed Microsoft binary by hash.

## Fields a rename keeps

Every Windows executable carries a version resource holding the `OriginalFileName` its developer gave it, and renaming the file on disk leaves that resource untouched. [Sysmon](/docs/sources) event 1 records it in `OriginalFileName`, and the [pipeline](/docs/pipelines) maps it to each backend's column. Windows Security event 4688 does not record it at all, so everything on this page needs Sysmon or an EDR (endpoint detection and response) underneath it.

| Field | Value for `rundll32.exe` | Changes when renamed? |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\rundll32.exe` | Yes |
| `OriginalFileName` | `RUNDLL32.EXE` | No |
| `Hashes` | Differs per Windows build | No |

An attacker who edits the resource to hide the original name breaks the Microsoft signature in the process, so they end up choosing between a mismatched name and an invalid signature, and both are easy to detect. That logic only holds for Microsoft's binaries. For the attacker's own tools the resource tells you nothing, because they wrote it.

> [!FIELD] Microsoft, 2021
> In the [Solorigate second-stage analysis](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/), the attackers' tools were always renamed and placed in folders that mimicked existing software. AdFind ran as `SearchIndex.exe`, `sqlceip.exe` and `csrss.exe`, and the custom loaders carried version information copied from legitimate Windows files. Trust the version resource only for a file whose signature you also trust.

## Dumping LSASS with comsvcs

The example here is a favourite way to steal credentials without bringing any tools. `comsvcs.dll` exports `MiniDumpW`, and attackers call it through `rundll32.exe` to dump the memory of `lsass.exe` ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)). `MiniDumpW` is also export ordinal 24, so calling `#24` dumps the same memory without the function name ever appearing.

```bash
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Windows\Temp\out.dmp full
```

The rule below matches the textbook form of that command. The test events add the two variations an attacker would try next, the ordinal form and a renamed `rundll32.exe`, along with two harmless calls.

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

Both variations get through. Before reading on, try to close both gaps in the editor. The renamed copy needs a second way to recognise `rundll32`, and the ordinal call needs a second way to recognise the export.

## Matching the original name

The fix for the rename is to write `selection_img` as a list of maps. A list matches when any one map does, so the selection now accepts either the path or the original name. The command line needs a little more structure. `contains|all` insists on both `comsvcs` and `full`, and a second `contains` list accepts the function name or any of the ordinal forms collected in SigmaHQ's [Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml). The odd-looking `#65560` is in that list because it wraps around the 16-bit ordinal space back to 24.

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

All six events pass, and if you open the Defender tab you can see `OriginalFileName` became `ProcessVersionInfoOriginalFileName`. For production I would run the SigmaHQ rule, which is broader. The version here exists to show why each part of it is there.

## Catching the rename itself

The comsvcs rule only covers one thing a renamed `rundll32` might do. A broader rule fires on the rename itself, whatever comes after it, by looking for an original name of `RUNDLL32.EXE` on a path that does not end in `rundll32.exe`. SigmaHQ's [Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml) does this for about twenty tools, and I would deploy it alongside the specific rules.

Rename rules do find legitimate software, and how you exclude it decides whether the rule survives. Here a Contoso support tool ships `rundll32.exe` as `contoso-helper.exe`. Its hash is identical to the real `rundll32.exe`, so excluding that hash would also exclude every attacker who copies the same file. The filter below pins the exact install path and parent instead, which an attacker cannot reuse without writing to Program Files.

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

All six events pass, and the same file name dropped in a temp folder still alerts. The upper-case system path does not count as a rename because Sigma ignores case. Copy `OriginalFileName` values with the developer's casing anyway, because [Lucene](/docs/elastic/tuning#case-sensitivity) and hand-written ES|QL compare keyword fields exactly. The blind spot to know about is an empty `OriginalFileName`, which never alerts here, so I would pair this rule with one for unsigned executables in user-writable folders.

## References

- [SigmaHQ: Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml)
- [SigmaHQ: Potential Defense Evasion Via Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml)
- [SigmaHQ: Potential Defense Evasion Via Binary Rename](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [modexp: MiniDumpWriteDump via COM+ Services DLL](https://modexp.wordpress.com/2019/08/30/minidumpwritedump-via-com-services-dll/)
- [Sysmon event 1: Process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
- [ATT&CK T1036.003: Rename Legitimate Utilities](https://attack.mitre.org/techniques/T1036/003/)
- [ATT&CK T1003.001: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [ATT&CK T1218.011: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
