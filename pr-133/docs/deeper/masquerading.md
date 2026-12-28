# Fake system processes

> Catch malware named like a Windows system process or a Linux kernel thread, by its folder, its parent and its command line.

Source: https://detection.studio/docs/deeper/masquerading

> [!TIP] Page summary
> - Check system process names against exact folders with `startswith`, not `contains`.
> - Check the parent against the one process that starts it.
> - Put security product exceptions in a [filter file](https://detection.studio/docs/filtering) keyed on a full path in `C:\Program Files` and the parent.
> - On Linux, alert on any process creation event whose command line is a name in square brackets.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy) |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |

## Windows system processes

### Names, folders and parents

Naming malware `svchost.exe` or `lsass.exe` ([T1036.005](https://attack.mitre.org/techniques/T1036/005/)) works on you when you're tired and scrolling a process list. It is cheap, so attackers keep doing it. They usually get the name right and the path or the parent wrong, because each real process runs from one or two folders and starts from a known parent. The SANS [Hunt Evil poster](https://www.sans.org/posters/hunt-evil/) lists the normal values, and the table below covers the ones to check first.

| Process | Expected path | Expected parent |
| --- | --- | --- |
| `smss.exe` | `C:\Windows\System32\` | `System` |
| `wininit.exe` | `C:\Windows\System32\` | `smss.exe`, which then exits |
| `services.exe` | `C:\Windows\System32\` | `wininit.exe` |
| `lsass.exe` | `C:\Windows\System32\` | `wininit.exe` |
| `svchost.exe` | `C:\Windows\System32\` or `C:\Windows\SysWOW64\` | `services.exe` |

The rule below flags `svchost.exe` running outside the system folders. It excludes any path containing `System32`, but anyone can create a folder called `System32`. One of the test events is an attacker who did that in a writable directory.

```sigma live exercise focus="9-11"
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

The legitimate `SysWOW64` copy alerts. The fake `System32` folder does not alert. Before reading on, try to fix the filter so that it excludes only the two real folders.

### Anchoring the path

> [!SUCCESS]- Show the answer
> You fix it by anchoring the exclusion with `startswith` and listing each real folder in full. An attacker who wants to pass the check now has to write to `C:\Windows\System32`, and that needs administrator rights, which is a much bigger ask than a directory in `%TEMP%`. SigmaHQ's [Process Masquerading As SvcHost.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml) goes further and compares against the two full paths. Run that version.

```sigma live focus="9-12"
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

The lower-case path matches too, and the ES|QL output lowers the field before `starts_with`, so case does not matter there either. Leave the backslash in `endswith: '\svchost.exe'`, as without it `notsvchost.exe` matches too.

### Checking the parent

Your path check stops being useful once the attacker has administrator rights, because they can start the real `svchost.exe` in `System32` and inject into it. The parent then gives them away unless they [spoof it](https://detection.studio/docs/process-relationships#parents-that-lie) as well, because `services.exe` starts nearly every real service host. SigmaHQ's [Uncommon Svchost Parent Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.yml) excludes the few other parents that show up in real fleets, such as [Microsoft Defender](https://detection.studio/docs/defender)'s `MsMpEng.exe`. The version below trusts any parent ending in `\MsMpEng.exe`, which repeats the mistake from the first rule.

```sigma live exercise focus="10-13"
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

A fake Defender parent in `C:\Users\Public` gets through. Before reading on, try to tighten `filter_main_defender` to Defender's own folders. After platform updates it runs from `C:\ProgramData\Microsoft\Windows Defender\Platform\`, and before them from `C:\Program Files\Windows Defender\`.

### Moving Defender to a filter

> [!SUCCESS]- Show the answer
> Once the Defender exception is right, it should move out of the rule altogether. It describes your security product rather than the technique, and it will trip your other parent-child rules too. Put it in a filter file those rules share. The filter anchors the platform path with `startswith`, so the version folder can change with each platform update, and checks the file name with `endswith`. Both conditions are in one selection, so both have to hold.

```sigma live focus="2,8-9"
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

The decision left to you is what to do with an empty `ParentImage`, which some sources produce and this rule alerts on. SigmaHQ adds `filter_main_parent_null` to cut that noise, at the cost of hiding a process whose parent the attacker removed. Keeping the alert is the better default. A parentless `svchost.exe` is rare enough to investigate each one, so add the filter only for a log source you know drops the parent.

> [!FIELD] Mandiant, 2020
> In the SolarWinds intrusion, the attackers [replaced a legitimate utility](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) with their own, ran it, and restored the original. Their tool had the right name in the right folder, so name and path checks saw nothing. Mandiant's suggested detection looked for SMB sessions that delete, create, execute, delete and create a file in quick succession.

## Linux kernel threads

`ps` prints kernel threads in square brackets, such as `[kworker/0:1]`, and most people scroll past them. Linux malware borrows the look. ATT&CK lists Cyclops Blink and the KV Botnet as renaming themselves to a `kworker` thread, and anyone with a shell can do the same with `exec -a '[kworker/0:1]' ./implant`.

Real kernel threads are created inside the kernel and don't go through `execve`, so your sensor should have no process creation event for one. An event whose command line is a name in brackets is a program pretending to be one.

```sigma live focus="7-12"
title: Process started with a kernel thread name
id: e07b5c38-1f9d-4a62-bc74-6d28a0f3195e
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|startswith: '['
    CommandLine|endswith: ']'
  filter_main_test:
    CommandLine|startswith: '[ '
  condition: selection and not filter_main_test
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker starts an implant with exec -a", "Image": "/var/tmp/.cache/upd", "ParentImage": "/usr/bin/bash", "CommandLine": "[kworker/0:1]", "User": "www-data"},
  {"_expect": true, "_note": "An attacker borrows a different thread name", "Image": "/dev/shm/x", "ParentImage": "/usr/bin/dash", "CommandLine": "[ksoftirqd/2]", "User": "root"},
  {"_expect": false, "_note": "A shell script calls the test program, whose name is an opening bracket", "Image": "/usr/bin/[", "ParentImage": "/usr/bin/dash", "CommandLine": "[ -f /etc/default/cron ]", "User": "root"},
  {"_expect": false, "_note": "Splunk's process runner puts brackets in its own command line", "Image": "/opt/splunkforwarder/bin/splunkd", "ParentImage": "/opt/splunkforwarder/bin/splunkd", "CommandLine": "[splunkd pid=2114] splunkd -p 8089 start [process-runner]", "User": "splunk"},
  {"_expect": true, "_note": "An attacker names the implant after Splunk's process runner", "Image": "/tmp/splunkd", "ParentImage": "/usr/bin/bash", "CommandLine": "[splunkd pid=2114] splunkd -p 8089 start [process-runner]", "User": "www-data"}
]
```
```yaml filter focus="8-9"
title: Splunk forwarder process names
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - e07b5c38-1f9d-4a62-bc74-6d28a0f3195e # Process started with a kernel thread name
  selection:
    Image|startswith: '/opt/splunkforwarder/bin/'
  condition: not selection
```

The filter compares the program on disk, so copying Splunk's bracketed name gains the attacker nothing. Elastic's version of this rule carries the same Splunk exclusion.

Malware that renames itself after it starts gets past the rule, because the event was written with the original command line. BPFDoor works that way, overwriting its arguments with one of ten daemon names. You can find the ones that chose a bracketed name on the running host. Real kernel threads are children of `kthreadd`, which is process 2, and a fake one has some other parent. Ignore hits that end in `<defunct>`, because `ps` also brackets the names of zombie processes:

```bash
ps -eo pid,ppid,args | awk '$3 ~ /^\[/ && $1 != 2 && $2 != 2'
```

Run `readlink /proc/<pid>/exe` on each hit to get the program file to collect.

## Hunting tips

Exact-name rules catch `lsass.exe` in the wrong place and miss `lsas.exe`. In a ransomware case Microsoft investigated, the attackers [renamed PSCP to `lsas.exe`](https://www.microsoft.com/en-us/security/blog/2022/10/18/defenders-beware-a-case-for-post-ransomware-investigations/) and ran it from `C:\Windows\Temp`. Run a weekly hunt for process names one character away from the names in the table above, and add SigmaHQ's homoglyph rule for Cyrillic lookalike characters, as neither case reaches an `endswith: '\lsass.exe'` selection.

The Phorpiex botnet dropped its loader as `lsass.exe` or `svchost.exe` in a folder named with a random number 13 to 15 digits long, such as `C:\19197205241657\lsass.exe`. Microsoft's [hunting query for it](https://www.microsoft.com/en-us/security/blog/2021/05/20/phorpiex-morphs-how-a-longstanding-botnet-persists-and-thrives-in-the-current-threat-environment/) matched the fake process names against a regex for that folder shape. A folder made only of digits is rare across a fleet, so you can add it as a second condition to a hunt that would be too noisy on names alone.

A folder named `C:\Windows \System32\`, with a space after `Windows`, reads as the real one in a process list. SigmaHQ's TrustedPath rule describes these mock folders as a UAC bypass method and flags any image under one at `critical`. The anchored `startswith` filter above treats that path as outside System32 and alerts, while the original `contains: '\System32\'` filter hides it.

## Testing with Atomic Red Team

This [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) compiles a harmless program, writes it to `C:\Windows\Temp\svchost.exe` and starts it from PowerShell. The path rule and the parent rule should both alert. If only one does, check that your process events carry the parent.

```powershell
$guid = '35eb8d16-9820-4423-a2a1-90c4f5edd9ca'
Invoke-AtomicTest T1036.005 -TestGuids $guid
Invoke-AtomicTest T1036.005 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Masquerade as a built-in system executable](https://detection.studio/labs/replay?test=T1036.005-2) | 13, up to high |
| [Masquerading cmd.exe as VEDetector.exe](https://detection.studio/labs/replay?test=T1036.005-3) | 8, up to high |
| [Execute a process from a directory masquerading as the current parent directory](https://detection.studio/labs/replay?test=T1036.005-1) | 2, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Files With System Process Name In Unsuspected Locations](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_creation_system_file.yml) | SigmaHQ/sigma | The file write of a system process name outside the system folders, before it runs |
| [TrustedPath UAC Bypass Pattern](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_uac_bypass_trustedpath.yml) | SigmaHQ/sigma | Any image under the trailing-space `C:\Windows \` mock folder |
| [Potential MsiExec Masquerading](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_msiexec_masquerading.yml) | SigmaHQ/sigma | `msiexec.exe` by name or `OriginalFileName` outside System32, SysWOW64 and WinSxS |
| [Potential Binary Impersonating Sysinternals Tools](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_tools_masquerading.yml) | SigmaHQ/sigma | Sysinternals file names whose PE `Company` or `Product` isn't Sysinternals |
| [Potential Homoglyph Attack Using Lookalike Characters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_homoglyph_cyrillic_lookalikes.yml) | SigmaHQ/sigma | Cyrillic characters that look like Latin letters in a command line |
| [Masquerading as Linux Crond Process](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/execve/lnx_auditd_masquerading_crond.yml) | SigmaHQ/sigma | auditd `execve` of `cp /bin/sh .../crond`, the Linux version of the trick |
| [Svchost Not Matching Normal Execution Parameters](https://github.com/mbabinski/Sigma-Rules/blob/main/2022_RedCanary_ThreatDetectionReport/svchost_wout_normal_parameters.yml) | mbabinski/Sigma-Rules | `svchost.exe` started without `-k`, whatever its folder (experimental) |
| [SearchIndexer suspicious process activity](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-searchindexer%20suspicious%20process%20activity.yaml) | mdecrevoisier/SIGMA-detection-rules | `SearchIndexer.exe` outside System32 or starting itself (experimental) |

## References

- [SigmaHQ: Suspicious Process Masquerading As SvcHost.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.yml)
- [SigmaHQ: Uncommon Svchost Parent Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.yml)
- [SigmaHQ: System File Execution Location Anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_system_exe_anomaly.yml)
- [SigmaHQ: Windows Processes Suspicious Parent Directory](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_proc_wrong_parent.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Microsoft: Solorigate second-stage activation, from SUNBURST to TEARDROP and Raindrop](https://www.microsoft.com/en-us/security/blog/2021/01/20/deep-dive-into-the-solorigate-second-stage-activation-from-sunburst-to-teardrop-and-raindrop/)
- [Mandiant: SUNBURST and the SolarWinds supply chain](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
- [SANS: Hunt Evil poster](https://www.sans.org/posters/hunt-evil/)
- [ATT&CK T1036.005: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [ATT&CK T1036.011: Overwrite Process Arguments](https://attack.mitre.org/techniques/T1036/011/)
- [Elastic: Process masquerading as kernel process](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/linux/defense_evasion_process_masquerading_as_kernel_process.toml)
- [Microsoft: Phorpiex morphs, how a longstanding botnet persists and thrives](https://www.microsoft.com/en-us/security/blog/2021/05/20/phorpiex-morphs-how-a-longstanding-botnet-persists-and-thrives-in-the-current-threat-environment/)
- [Microsoft: Defenders beware, a case for post-ransomware investigations](https://www.microsoft.com/en-us/security/blog/2022/10/18/defenders-beware-a-case-for-post-ransomware-investigations/)
- [BleepingComputer: Bypassing Windows 10 UAC with mock folders and DLL hijacking](https://www.bleepingcomputer.com/news/security/bypassing-windows-10-uac-with-mock-folders-and-dll-hijacking/)
