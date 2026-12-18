---
icon: hunt
title: Renamed binaries
description: Identify system tools by their PE metadata, whatever the file is called.
badges: ["OriginalFileName", "contains|all", "filters"]
---

A rule that identifies a program by its path, such as `Image|endswith: '\rundll32.exe'`, trusts the attacker to keep the file name. Copying `rundll32.exe` to `C:\Users\Public\notepad.exe` takes one command and needs no special rights, and the copy behaves exactly like the original. ATT&CK tracks this as [T1036.003 Rename Legitimate Utilities](https://attack.mitre.org/techniques/T1036/003/), and it defeats every rule that relies on the image name alone.

This page uses a well-known credential theft technique, dumping LSASS memory with `comsvcs.dll`, to show a path-based rule failing. The fix uses metadata inside the executable that a rename does not change. The page then builds a general rule for renamed system binaries and explains why a file hash is the wrong exclusion for it.

## What a rename does not change

Every Windows executable carries a version resource, a block of metadata compiled into the file. It includes the product name, the company, a description and the `OriginalFileName` that the developer gave the file. Renaming the file on disk changes its path and nothing else. The version resource, the code signature and the file hash all stay the same.

[Sysmon](/docs/sources) reads the version resource when a process starts and records it in the `OriginalFileName`, `Description`, `Product` and `Company` fields of event 1. [Microsoft Defender](/docs/defender) for Endpoint stores the same data in columns such as `ProcessVersionInfoOriginalFileName`. Sigma rules use the Sysmon names, and the [pipeline](/docs/pipelines) for each backend maps them. Windows Security event 4688 does not include the version resource, so these techniques need Sysmon, an EDR, or another source that records it.

| Field | Value for `rundll32.exe` | Changes when renamed? |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\rundll32.exe` | Yes |
| `OriginalFileName` | `RUNDLL32.EXE` | No |
| `Hashes` | Differs per Windows build | No |

An attacker can still edit the version resource, but doing so breaks the Microsoft signature on the file. A rule that checks the original name, combined with signature checks elsewhere, forces the attacker to choose between two things that are each easy to detect.

> [!FIELD] Microsoft, 2021
> In the [Solorigate second-stage analysis](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/), the attackers' tools were always renamed and placed in folders that mimicked existing software. AdFind ran as `SearchIndex.exe`, `sqlceip.exe` and `csrss.exe`, among others, and the custom loaders carried version information copied from legitimate Windows files. The version resource is only trustworthy for a file whose signature you also trust.

## How comsvcs.dll dumps LSASS

The Windows system library `comsvcs.dll` exports a function called `MiniDumpW`, which writes a memory dump of any process. Attackers call it through `rundll32.exe` to dump the memory of `lsass.exe`, which holds credential material for logged-on users. This is [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/), and the command looks like this.

```bash
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Windows\Temp\out.dmp full
```

> [!FIELD] Microsoft, 2022
> Microsoft's post on [LSASS credential dumping](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) found in its March to August 2022 threat data that LOLBins such as `comsvcs.dll`, `procdump.exe` and `taskmgr.exe` were still popular for this. It recommends the Defender attack surface reduction rule for LSASS, which acts on access to the LSASS process rather than on a file name or command line.

The function name is not the only way to call it. `rundll32` also accepts an export ordinal, and `MiniDumpW` is ordinal 24 in `comsvcs.dll`, so `#24` does the same job. The SigmaHQ rule [Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml) also covers `#+24`, `#-...` forms and `#65560`, which wraps around the 16-bit ordinal space back to 24.

## The naive rule

The rule below matches the textbook form of the command. The test events include the textbook form, the ordinal form, a renamed copy of `rundll32.exe` and two harmless uses of `rundll32`, one of which also mentions `comsvcs.dll`.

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
  {"_expect": true, "_note": "function name", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "ordinal", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, #24 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "renamed rundll32", "Image": "C:\\Users\\Public\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "notepad.exe comsvcs.dll MiniDump 624 C:\\Users\\Public\\n.dmp full"},
  {"_expect": false, "_note": "control panel", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "COM+ registration", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll,DllRegisterServer"}
]
```

The textbook dump alerts and both harmless events stay quiet, but the ordinal and the renamed copy get through. Before reading on, try to fix both gaps in the editor. The renamed copy needs a second way to recognise `rundll32`, and the ordinal needs a second way to recognise the export.

## Matching on the original name

A selection can be a list of maps instead of a single map. Each map in the list is an alternative, so the selection matches when any one of them does. That is how to say "the image ends in `rundll32.exe`, or the original file name is `RUNDLL32.EXE`", and it is the pattern SigmaHQ uses in almost every rule about a built-in tool.

The ordinal needs the same treatment on the command line. The fixed rule keeps `comsvcs` and `full` as required words with `contains|all`, because every dump command needs both, and then accepts either the function name or one of the ordinal forms with a plain `contains` list. Two conditions on the same field in one selection are combined with `and`, so the order of the entries does not matter.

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
  {"_expect": true, "_note": "function name", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "ordinal", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, #24 624 C:\\Windows\\Temp\\out.dmp full"},
  {"_expect": true, "_note": "renamed rundll32", "Image": "C:\\Users\\Public\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "notepad.exe comsvcs.dll MiniDump 624 C:\\Users\\Public\\n.dmp full"},
  {"_expect": true, "_note": "wrapped ordinal", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32 comsvcs.dll #65560 624 C:\\Windows\\Temp\\a.bin full"},
  {"_expect": false, "_note": "control panel", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "COM+ registration", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll,DllRegisterServer"}
]
```

All six events behave as expected. Switch to the Microsoft Defender target and look at the converted query: `OriginalFileName` became `ProcessVersionInfoOriginalFileName`, so the same rule works on Defender data without any change. The renamed copy would also defeat a rule that looked for `rundll32` in the command line, because the attacker controls the first word of the command line too.

> [!NOTE] The SigmaHQ rule is broader
> The SigmaHQ version adds `CommandLine|contains: 'rundll32'` as a third way to recognise the image, and a separate `selection_generic` that catches the ordinal without any image check. Those additions catch more variants at the cost of a longer query. Start from the SigmaHQ rule in production and use the version above to understand why each part is there.

## A general renamed binary rule

The comsvcs rule catches one technique. A broader rule catches the rename itself, whatever the attacker does next: the original name says `RUNDLL32.EXE`, but the path does not end in `rundll32.exe`. SigmaHQ's [Potential Defense Evasion Via Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml) does this for about twenty tools. The version below covers four, which is enough to show how it works.

Sigma compares strings without regard to case, so `C:\Windows\System32\RUNDLL32.EXE` does not count as a rename. That matters because Windows itself is inconsistent about case in paths, and a case-sensitive comparison here would raise an alert on ordinary system activity.

This rule needs an exclusion too. A Contoso support tool ships a renamed copy of `rundll32.exe` as `contoso-helper.exe` and runs it from its own folder. The obvious exclusion is the file hash, but a renamed Microsoft binary has the same hash as the original. An exclusion on that hash would also exclude every attacker who copies the same file, which is the entire point of the rule. The exclusion has to describe the context instead: the exact path in `C:\Program Files`, which needs administrator rights to write, and the parent process that starts it.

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
  {"_expect": true, "_note": "renamed rundll32", "Image": "C:\\Users\\Public\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "renamed powershell", "Image": "C:\\ProgramData\\svc\\update.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\Windows\\System32\\wscript.exe"},
  {"_expect": false, "_note": "real rundll32", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "upper-case path", "Image": "C:\\WINDOWS\\SYSTEM32\\RUNDLL32.EXE", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\System32\\svchost.exe"},
  {"_expect": false, "_note": "Contoso helper", "Image": "C:\\Program Files\\Contoso\\Support\\contoso-helper.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Program Files\\Contoso\\Support\\contoso-support.exe"},
  {"_expect": true, "_note": "same name, user folder", "Image": "C:\\Users\\alice\\AppData\\Local\\Temp\\contoso-helper.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe"}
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

All six events behave as expected. The last one uses the same file name as the support tool, but from a temporary folder and under `cmd.exe`, so the filter does not apply and the alert fires. Note also that `OriginalFileName` values keep the developer's casing, such as `CertUtil.exe` and `Cmd.Exe`. The match is case-insensitive in Sigma, but copy the values from real events when you can, because a few backends compare exactly. The [ES|QL](/docs/elastic) query above uses `in (...)`, which is case-sensitive on keyword fields.

> [!WARNING] Missing metadata is not a rename
> Some executables have no version resource, and some event sources leave `OriginalFileName` empty. A rule built on `selection and not filter` only fires when the original name is present and wrong, so an empty field never alerts. That is the right default, but it means an attacker can strip the resource from their own tools. Pair this rule with detections for unsigned executables in user-writable folders.

## Why keep it in Sigma

Renamed-binary detection depends on fields that every vendor names differently. The same rule above becomes `OriginalFileName` in [Splunk](/docs/splunk) with Sysmon, `ProcessVersionInfoOriginalFileName` in Defender, and `process.pe.original_file_name` in Elastic's ECS. Switch the targets in the last example to see all three. Writing it once in Sigma and letting the pipeline choose the field means the rule survives a move between products. The list of tools grows over time, and in Sigma each new tool is one line in two lists, which a reviewer can check for the matching entry.

## References

- [SigmaHQ: Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml)
- [SigmaHQ: Potential Defense Evasion Via Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml)
- [SigmaHQ: Potential Defense Evasion Via Binary Rename](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary.yml)
- [Microsoft: Solorigate second-stage activation, from SUNBURST to TEARDROP and Raindrop](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [modexp: MiniDumpWriteDump via COM+ Services DLL](https://modexp.wordpress.com/2019/08/30/minidumpwritedump-via-com-services-dll/)
- [Sysmon event 1: Process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
- [ATT&CK T1036.003: Rename Legitimate Utilities](https://attack.mitre.org/techniques/T1036/003/)
- [ATT&CK T1003.001: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [ATT&CK T1218.011: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
