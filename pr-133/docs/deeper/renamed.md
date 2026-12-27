# Renamed binaries

> Catch renamed system tools by the original file name compiled into them.

Source: https://detection.studio/docs/deeper/renamed

Copying `rundll32.exe` to `notepad.exe` is enough to get past every rule keyed on the image path, which is why attackers do it so often. The rename only changes the path, though. The version resource compiled into the file still says `RUNDLL32.EXE`, and the rules below build on that field.

> [!TIP] Do this
> 1. Identify built-in tools with `- Image|endswith: '\rundll32.exe'` or `- OriginalFileName: 'RUNDLL32.EXE'` as a list of alternatives.
> 2. Exclude a vendor's renamed copy in a [filter file](https://detection.studio/docs/filtering) keyed on its full path. Don't exclude a renamed Microsoft binary by hash.

## Logs to collect

| Log | Setting |
| --- | --- |
| Windows process creation | [Sysmon](https://detection.studio/docs/coverage/telemetry#sysmon) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/coverage/telemetry#windows-audit-policy). 4688 has no `OriginalFileName`. |

## Fields a rename keeps

Every Windows executable carries a version resource holding the `OriginalFileName` its developer gave it, and renaming the file on disk leaves that resource untouched. [Sysmon](https://detection.studio/docs/coverage/telemetry) event 1 records it in `OriginalFileName`, and the [pipeline](https://detection.studio/docs/data-quality/field-mapping) maps it to each backend's column. Windows Security event 4688 does not record it at all, so each rule on this page needs Sysmon or an EDR (endpoint detection and response) underneath it.

| Field | Value for `rundll32.exe` | Changes when renamed? |
| --- | --- | --- |
| `Image` | `C:\Windows\System32\rundll32.exe` | Yes |
| `OriginalFileName` | `RUNDLL32.EXE` | No |
| `Hashes` | Differs per Windows build | No |

An attacker who edits the resource to hide the original name breaks the Microsoft signature in the process, so they end up choosing between a mismatched name and an invalid signature, and both are easy to detect. That logic only holds for Microsoft's binaries. For the attacker's own tools the resource tells you nothing, because they wrote it.

> [!FIELD] Microsoft, 2021
> In the [Solorigate second-stage analysis](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/), the attackers renamed each of their tools and placed them in folders that mimicked existing software. AdFind ran as `SearchIndex.exe`, `sqlceip.exe` and `csrss.exe`, and the custom loaders carried version information copied from legitimate Windows files. Trust the version resource only for a file whose signature you also trust.

## Dumping LSASS with comsvcs

The example here is a favourite way to steal credentials without bringing any tools. `comsvcs.dll` exports `MiniDumpW`, and attackers call it through `rundll32.exe` to dump the memory of `lsass.exe` ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)). `MiniDumpW` is also export ordinal 24, so calling `#24` dumps the same memory without the function name ever appearing.

```bash
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Windows\Temp\out.dmp full
```

The rule below matches the textbook form of that command. The test events add the two variations an attacker would try next, the ordinal form and a renamed `rundll32.exe`, along with two harmless calls.

```sigma live exercise focus="6-12"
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

> [!SUCCESS]- Show the answer
> The fix for the rename is to write `selection_img` as a list of maps. A list matches when any one map does, so the selection now accepts either the path or the original name. The command line needs a little more structure. `contains|all` insists on both `comsvcs` and `full`, and a second `contains` list accepts the function name or any of the ordinal forms collected in SigmaHQ's [Process Memory Dump Via Comsvcs.DLL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.yml). The odd-looking `#65560` is in that list because it wraps around the 16-bit ordinal space back to 24.

```sigma live focus="6-19"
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

Open the Defender tab and you can see `OriginalFileName` became `ProcessVersionInfoOriginalFileName`. For production, you're better off with the SigmaHQ rule, as it's broader. The version here exists to show why each part of it is there.

## Catching the rename itself

The comsvcs rule only covers one thing a renamed `rundll32` might do. A broader rule fires on the rename itself, whatever comes after it, by looking for an original name of `RUNDLL32.EXE` on a path that does not end in `rundll32.exe`. SigmaHQ's [Rename Of Highly Relevant Binaries](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.yml) does this for about twenty tools, and you should deploy it alongside the specific rules.

Rename rules do find legitimate software, and how you exclude it decides whether the rule survives. Here a Contoso support tool ships `rundll32.exe` as `contoso-helper.exe`. Its hash is identical to the real `rundll32.exe`, so excluding that hash would also exclude every attacker who copies the same file. The filter below pins the exact install path and parent instead, which an attacker cannot reuse without writing to Program Files.

```sigma live focus="6-18"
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

The same file name dropped in a temp folder still alerts. The upper-case system path does not count as a rename because Sigma ignores case. You should still copy `OriginalFileName` values with the developer's casing, as [Lucene](https://detection.studio/docs/elastic#case-sensitivity) and hand-written ES|QL compare keyword fields exactly. The blind spot to know about is an empty `OriginalFileName`, which does not alert here, so you should pair this rule with one for unsigned executables in user-writable folders.

## Hunting tips

Elastic's [Renamed Utility Executed with Short Program Name](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_suspicious_short_program_name.toml) catches renames you didn't list. It matches any process named with a single letter or digit plus `.exe` that still carries an original file name, which covers staged copies such as `a.exe` or `1.exe` of any signed tool. It needs no list of tools, so it pairs well with the selection above. The query has no exclusions, and Elastic rates legitimate hits as unlikely.

If a fleet logs only event 4688, you can't see `OriginalFileName`, so key on arguments that only one binary accepts. SigmaHQ's Potential Renamed Rundll32 Execution alerts on `DllRegisterServer` from any image other than `rundll32.exe`, and the Red Canary 2024 rules in mbabinski's repository do the same for `iex` outside `powershell.exe`. For PowerShell, classic event 400 records the host path in `HostApplication`, which survives a rename without Sysmon.

## Testing with Atomic Red Team

The first [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) copies `cmd.exe` to `C:\Windows\Temp\lsass.exe` and runs it, and the rename rule should alert. The second runs `wscript.exe` as `svchost.exe`, which the rule misses because its list holds four programs. Add `wscript.exe` and `cscript.exe` to both halves of the rule and run it again.

```powershell
$cmd = '5ba5a3d1-cf3c-4499-968a-a93155d1f717'
$wscript = '24136435-c91a-4ede-9da1-8b284a1c1a23'
Invoke-AtomicTest T1036.003 -TestGuids $cmd
Invoke-AtomicTest T1036.003 -TestGuids $wscript -GetPrereqs
Invoke-AtomicTest T1036.003 -TestGuids $wscript
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Masquerading as Windows LSASS process](https://detection.studio/labs/replay?test=T1036.003-1) | 8, up to high |
| [Masquerading - wscript.exe running as svchost.exe](https://detection.studio/labs/replay?test=T1036.003-4) | 13, up to high |
| [Masquerading - windows exe running as different windows exe](https://detection.studio/labs/replay?test=T1036.003-7) | 14, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Potential Renamed Rundll32 Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_rundll32_dllregisterserver.yml) | SigmaHQ/sigma | `DllRegisterServer` from an image other than `rundll32.exe`, so it works on 4688 without `OriginalFileName` |
| [Renamed Powershell Under Powershell Channel](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_classic/posh_pc_renamed_powershell.yml) | SigmaHQ/sigma | PowerShell event 400 whose `HostApplication` is not a `powershell.exe` path |
| [LOL-Binary Copied From System Directory](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_copy_system_dir_lolbin.yml) | SigmaHQ/sigma | The `copy`, `Copy-Item` or `robocopy` of a System32 tool that comes before the rename |
| [Renamed ProcDump Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_sysinternals_procdump.yml) | SigmaHQ/sigma | ProcDump under any other name, matched by its original name or its `-ma` and `-accepteula` flags |
| [Processes Executing with Unusual Command Lines](https://github.com/mbabinski/Sigma-Rules/blob/main/2024_RedCanary_ThreatDetectionReport/technique_rename_system_utils_unusual_cmdline.yml) | mbabinski/Sigma-Rules | `iex` or `Invoke-Expression` from any image but `powershell.exe` (experimental, low level) |
| [Masquerading as Linux Crond Process](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/execve/lnx_auditd_masquerading_crond.yml) | SigmaHQ/sigma | The Linux variant, `cp /bin/sh` to a file named `crond` (auditd) |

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
- [Red Canary: Rename System Utilities](https://redcanary.com/threat-detection-report/techniques/rename-system-utilities/)
- [Elastic: Renamed Utility Executed with Short Program Name](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_suspicious_short_program_name.toml)
- [MITRE ATT&CK: DET0005 Renamed Legitimate Utility Execution](https://attack.mitre.org/detectionstrategies/DET0005)
