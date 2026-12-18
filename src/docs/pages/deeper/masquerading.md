---
icon: hunt
title: Process masquerading
description: Catch system process names running from the wrong folder or parent.
badges: ["endswith", "startswith", "filters"]
---

Malware often names itself after a Windows system process, such as `svchost.exe` or `lsass.exe`, because those names appear dozens of times in any process list and an analyst skims past them. ATT&CK calls this [T1036.005 Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/). The name is the only thing the attacker gets for free. A real system process also runs from a specific folder and is started by a specific parent, and a fake one usually gets at least one of those wrong.

This page builds two rules around those facts, both simplified from SigmaHQ rules. The first checks where a process runs from, and shows why a loose path check is easy to walk around. The second checks who started it, and moves a legitimate exception into a filter file without opening a gap.

## What normal looks like

Windows starts its core processes in a fixed order, and each one has a known parent and a known location. The SANS [Hunt Evil poster](https://www.sans.org/posters/hunt-evil/) is the standard reference. The rows below are the ones most often imitated.

| Process | Expected path | Expected parent |
| --- | --- | --- |
| `smss.exe` | `C:\Windows\System32\` | `System` |
| `wininit.exe` | `C:\Windows\System32\` | `smss.exe`, which then exits |
| `services.exe` | `C:\Windows\System32\` | `wininit.exe` |
| `lsass.exe` | `C:\Windows\System32\` | `wininit.exe` |
| `svchost.exe` | `C:\Windows\System32\` or `C:\Windows\SysWOW64\` | `services.exe` |

There are exceptions, and the rules below show how to handle them. The point is that the expected values are short, exact and stable across Windows versions, which makes them good detection material. A rule that says "this name, anywhere else" has few legitimate matches.

> [!FIELD] MITRE ATT&CK, 2026
> The [procedure examples](https://attack.mitre.org/techniques/T1036/005/) for this technique read like the table above in reverse. Carbanak named its malware `svchost.exe`, Sandworm Team named a binary `explorer.exe`, and the OutSteel stealer saved its next stage as `%TEMP%\svjhost.exe`. That last one is one letter off, so a rule on the exact name never fires; the [renamed binaries](/docs/deeper/renamed) page covers that gap with `OriginalFileName`.

## Checking the location

The rule below looks for `svchost.exe` outside the system folders. Its author excluded any path that contains `System32`, which seems reasonable at first glance. The test events include two fakes, the two genuine locations, and an attacker who created a folder called `System32` inside a writable directory.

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
  {"_expect": true, "_note": "temp folder", "Image": "C:\\Windows\\Temp\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "user profile", "Image": "C:\\Users\\alice\\AppData\\Roaming\\svchost.exe", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "System32", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": false, "_note": "SysWOW64", "Image": "C:\\Windows\\SysWOW64\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": true, "_note": "fake System32", "Image": "C:\\Users\\Public\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"}
]
```

Three of the five events behave as expected. The `SysWOW64` copy raises an alert it should not, and the fake `System32` folder slips through because its path contains the text the filter looks for. Before reading on, try to fix the filter so that only the two real folders are excluded.

## Anchoring the path

The fix is to anchor the exclusion at the start of the path with `startswith`, and to list each real folder in full. `C:\Users\Public\System32\` does not start with `C:\Windows\System32\`, so it no longer matches the filter. An attacker who wants to pass this check has to write to `C:\Windows\System32`, which needs administrator rights and is itself worth an alert.

The SigmaHQ rule [Suspicious Process Masquerading As SvcHost.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml) goes one step further and compares the full `Image` value against the two exact paths. That is stricter still, because it also rejects `C:\Windows\System32\Tasks\svchost.exe`. Exact values are the best choice when you know every legitimate path, and `startswith` is the fallback when there are too many to list. The broader [System File Execution Location Anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_system_exe_anomaly.yml) applies the same idea to about fifty system binaries at once.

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
  {"_expect": true, "_note": "temp folder", "Image": "C:\\Windows\\Temp\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "user profile", "Image": "C:\\Users\\alice\\AppData\\Roaming\\svchost.exe", "ParentImage": "C:\\Windows\\explorer.exe"},
  {"_expect": false, "_note": "System32", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": false, "_note": "SysWOW64", "Image": "C:\\Windows\\SysWOW64\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"},
  {"_expect": true, "_note": "fake System32", "Image": "C:\\Users\\Public\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": false, "_note": "lower case", "Image": "c:\\windows\\system32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe"}
]
```

All six events now behave as expected, including the lower-case path, because Sigma string matches ignore case. Not every backend keeps that promise: switch to ES|QL and the query uses `starts_with`, which compares exactly, so the [Elastic](/docs/elastic) guide is worth reading before you deploy path rules there. The rule assumes Windows is installed on `C:`. If some of your hosts use another drive, add their paths to the list rather than loosening the filter back to `contains`.

> [!TIP] Use `endswith` with the backslash
> The selection is `endswith: '\svchost.exe'`, with the leading backslash. Without it, `endswith: 'svchost.exe'` also matches `notsvchost.exe` and `my-svchost.exe`. Those are not the process you care about, and every extra match is one more event the filter has to get right.

## Checking the parent

> [!FIELD] Mandiant, 2020
> During the SolarWinds intrusion, the attackers used a [temporary file replacement technique](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor): they replaced a legitimate utility with their own, ran it, and then restored the original. For as long as it ran, their tool had the right name in the right folder, so a check on name or path had nothing to see. Mandiant's suggested detection looked at behaviour instead: SMB sessions that delete, create, execute, delete and create a file in a short time.

A copy of the genuine `svchost.exe` placed in `C:\Windows\System32` by an administrator passes the location check. It still has to be started by something, and the real service host is only ever started by `services.exe`. The SigmaHQ rule [Uncommon Svchost Parent Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.yml) builds on this, and its exclusions list the few other parents seen in practice, such as [Microsoft Defender](/docs/defender)'s `MsMpEng.exe`.

The rule below follows the same pattern. Like the first rule on this page, its Defender exclusion has a weakness. It trusts any parent whose path ends in `\MsMpEng.exe`, and the last test event is an attacker's loader with that name in a user-writable folder.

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
  {"_expect": false, "_note": "services.exe", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe", "CommandLine": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p"},
  {"_expect": true, "_note": "started by cmd", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "started by Office", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "CommandLine": "svchost.exe -k LocalService"},
  {"_expect": false, "_note": "Defender", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "fake Defender", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Users\\Public\\Windows Defender\\MsMpEng.exe", "CommandLine": "svchost.exe"}
]
```

Four of the five events behave as expected, and the fake Defender parent gets through. Before reading on, try to tighten `filter_main_defender` so that only Defender's own folders count. Defender runs from `C:\ProgramData\Microsoft\Windows Defender\Platform\` after platform updates, and from `C:\Program Files\Windows Defender\` on hosts that have not updated.

## Moving the exception to a filter

The Defender exception is a fact about the security product, not about masquerading. Other rules on parent-child relationships trip over the same Defender behaviour, and some teams run a different antivirus product altogether. That makes it a good candidate for a [Sigma filter](/docs/pipelines/filters): the rule keeps only the `services.exe` expectation, and the Defender exclusion lives in a separate file that names each rule it applies to.

The filter anchors the parent at the start of the path with `startswith`, so that the version folder under `Platform` can change with each update, and checks the file name with `endswith`. Both conditions sit in one selection, so both must hold. A `MsMpEng.exe` in any other folder, including one called `Windows Defender` under `C:\Users\Public`, no longer qualifies.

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
  {"_expect": false, "_note": "services.exe", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\services.exe", "CommandLine": "C:\\Windows\\system32\\svchost.exe -k netsvcs -p"},
  {"_expect": true, "_note": "started by cmd", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "started by Office", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "CommandLine": "svchost.exe -k LocalService"},
  {"_expect": false, "_note": "Defender", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "fake Defender", "Image": "C:\\Windows\\System32\\svchost.exe", "ParentImage": "C:\\Users\\Public\\Windows Defender\\MsMpEng.exe", "CommandLine": "svchost.exe"}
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

All five events behave as expected. The genuine Defender parent is excluded by the filter, and the fake one under `C:\Users\Public` still alerts. Writing a fake `MsMpEng.exe` into either Defender folder needs administrator rights at least, which is a far higher bar than naming a file.

> [!WARNING] Empty parents
> Some event sources leave `ParentImage` empty, for example when the parent exited before the event was written or when the collector does not record it. In this rule an empty parent is not `services.exe`, so it alerts. The SigmaHQ rule adds `filter_main_parent_null` and `filter_main_parent_empty` to exclude those cases. Decide which way you want to fail: excluding empty parents reduces noise, but it also hides any process whose parent the attacker managed to remove.

## The same pattern for lsass.exe

The pattern carries over to any process in the table. For `lsass.exe`, both checks fit in one rule, because the expected path and parent are both a single value. A fake `lsass.exe` started from a user folder fails both, and a genuine `lsass.exe` started by anything other than `wininit.exe` fails the parent check. Both are worth a high-severity alert.

```yaml [rules/lsass_unexpected_parent_or_path.yml]
title: Lsass with an unexpected path or parent
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\lsass.exe'
  filter_main_expected:
    Image: 'C:\Windows\System32\lsass.exe'
    ParentImage: 'C:\Windows\System32\wininit.exe'
  condition: selection and not filter_main_expected
level: high
```

## Why keep it in Sigma

Masquerading rules are mostly exclusions, and exclusions are where detection rules quietly decay. Each new false positive tempts someone to add a short `endswith` or `contains` entry, and each of those entries is a name an attacker can borrow. Keeping the rule in Sigma and the exceptions in filter files makes every exception a separate, reviewable change, and the test events with the fake `System32` folder and the fake Defender parent stop a loose exception from merging unnoticed.

## References

- [SigmaHQ: Suspicious Process Masquerading As SvcHost.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml)
- [SigmaHQ: Uncommon Svchost Parent Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.yml)
- [SigmaHQ: System File Execution Location Anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_system_exe_anomaly.yml)
- [SigmaHQ: Windows Processes Suspicious Parent Directory](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_proc_wrong_parent.yml)
- [Mandiant: SUNBURST and the SolarWinds supply chain](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
- [SANS: Hunt Evil poster](https://www.sans.org/posters/hunt-evil/)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1036.005: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
