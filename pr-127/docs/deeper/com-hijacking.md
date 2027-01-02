# COM hijacking

> Catch per-user COM registrations that shadow a machine-wide class, including the TreatAs and ScriptletURL variants.

Source: https://detection.studio/docs/deeper/com-hijacking

> [!TIP] Page summary
> - Alert on writes to `InprocServer32`, `LocalServer32`, `TreatAs` and `ScriptletURL` under the user's class hive, which Sysmon logs as `HKU\<SID>_Classes\CLSID\`.
> - Don't match `\Software\Classes\CLSID\`. It catches every MSI install in `HKLM` and misses the per-user hive.
> - Exclude OneDrive, Teams and browser updates in a [filter file](https://detection.studio/docs/filtering) that pairs the writing process with the DLL's folder.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows registry values](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-13-registryevent-value-set) | Sysmon event 13: a process sets a registry value under a path the configuration includes | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 13 for the keys below, or an EDR sensor |

## Per-user classes win

A signed Microsoft process can load an attacker's DLL even when the machine-wide registration looks right. Check the user's hive too. A single key there can change which DLL loads without requiring administrator rights or a new autostart entry.

Windows builds `HKEY_CLASSES_ROOT` by merging `HKLM\Software\Classes` with `HKCU\Software\Classes`, and when the same CLSID is in both, the user's copy wins. Any user can write to their own hive, so the attacker picks a CLSID that `explorer.exe` or Office loads at every logon. The machine-wide key stays as it was. A check of `HKLM` finds nothing wrong.

<Screenshot src="https://detection.studio/images/docs/com-hijacking/per-user-clsid.png" alt="Two Registry Editor windows on the same CLSID InprocServer32 key, the HKEY_CURRENT_USER copy pointing at msaa.dll in AppData Local Temp and the HKEY_LOCAL_MACHINE copy pointing at oleacc.dll in System32" caption="Both keys hold the same CLSID. Windows merges them into HKEY_CLASSES_ROOT and the per-user copy wins, so every process that creates this class loads msaa.dll from Temp (1) and skips oleacc.dll (2)." />

COM hijacking turns up in real intrusions as well as red team kits. SigmaHQ's rule for hijacked system CLSIDs cites reports on Microsoft's Knotweed, RomCom's SnipBot and Kaspersky's ForumTroll, and ESET's write-up on RomCom's WinRAR zero-day (CVE-2025-8088) reports a shortcut that pointed a per-user `InprocServer32` key at a DLL called `msedge.dll` in `%TEMP%`.

There are four values to watch, all under `CLSID\{GUID}` in the user's hive.

| Subkey | Value it holds | Effect |
| --- | --- | --- |
| `InprocServer32` | Path to a DLL | The DLL loads into the process that creates the object |
| `LocalServer32` | Path to an EXE | COM starts the EXE with ` -Embedding` appended |
| `TreatAs` | Another CLSID | Requests for this class go to the attacker's class |
| `ScriptletURL` | URL of a `.sct` file | `scrobj.dll`, registered as the server, fetches and runs the scriptlet |

Sysmon event 13 (`registry_set` in Sigma) records each write, with the key in `TargetObject`, the stored path or CLSID in `Details` and the writer in `Image`.

A host on SwiftOnSecurity's stock [sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) doesn't send three of the four writes. The file includes registry events that end in `\InprocServer32\(Default)` and has no entry for `LocalServer32`, `TreatAs` or `ScriptletURL`. Review your own config and add an include for each, as the rule further down can only alert on events that reach the SIEM.

## Common rule failures

Compare the registry paths in the events with the one you'd expect from the documentation. Both the documentation and `reg add` commands use `HKCU\Software\Classes`, so the rule checks that key for a COM server registration.

```sigma live exercise focus="6-11"
title: Per-user COM server registered
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains: '\Software\Classes\CLSID\'
  selection_server:
    TargetObject|endswith:
      - '\InprocServer32\(Default)'
      - '\LocalServer32\(Default)'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "A PowerShell loader registers a DLL in Temp for the MSAA AccPropServices class", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\InprocServer32\\(Default)", "Details": "C:\\Users\\alice\\AppData\\Local\\Temp\\msaa.dll"},
  {"_expect": true, "_note": "An attacker points a class's local server at an EXE in the Public folder", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{0b91a74b-ad7c-4a9d-b563-29eef9167172}\\LocalServer32\\(Default)", "Details": "C:\\Users\\Public\\svc.exe"},
  {"_expect": false, "_note": "The Contoso agent installer registers its shell extension machine-wide", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\msiexec.exe", "TargetObject": "HKLM\\SOFTWARE\\Classes\\CLSID\\{6E1A2C40-1F3B-4B8E-9D2A-5C7F0E3B9A12}\\InprocServer32\\(Default)", "Details": "C:\\Program Files\\Contoso\\Agent\\shellext.dll"}
]
```

Both attacks get through and the MSI install alerts. Before reading on, try to work out the path Sysmon gave the attacker's key, and change `selection_key` to match it without matching `HKLM`.

## How to fix it

> [!SUCCESS]- Show the answer
> Sysmon reports the user's class hive as `HKU\<SID>_Classes\CLSID\...`, so `\Software\Classes\` isn't in the attacker's event at all. Windows stores `HKCU\Software\Classes` in its own hive file, `UsrClass.dat`, and mounts it under that name, the form you'll see in the comments of SigmaHQ's TreatAs rules. The `\Software\Classes\` string does appear in `HKLM\SOFTWARE\Classes`, so each installer matched.
>
> The fixed rule matches on `_Classes\`, which only the per-user hive carries, and checks `\CLSID\{` separately so the 32-bit `WOW6432Node\CLSID` view matches too. It adds the `TreatAs` and `ScriptletURL` variants. It ignores the folder in `Details`. Per-user installers put their DLLs in `AppData` as attackers do. Matching the folder adds nothing here, and the exclusions belong in a filter.

```sigma live focus="7-18"
title: COM server registered in the user class hive
id: 7c3e9a14-52d8-4b6f-a0e1-9d84c2f6b351
logsource:
  product: windows
  category: registry_set
detection:
  selection_hive:
    TargetObject|contains: '_Classes\'
  selection_clsid:
    TargetObject|contains: '\CLSID\{'
  selection_value:
    - TargetObject|endswith:
        - '\InprocServer32\(Default)'
        - '\LocalServer32\(Default)'
        - '\TreatAs\(Default)'
    - TargetObject|contains: '\ScriptletURL'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "A PowerShell loader registers a DLL in Temp for the MSAA AccPropServices class", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\InprocServer32\\(Default)", "Details": "C:\\Users\\alice\\AppData\\Local\\Temp\\msaa.dll"},
  {"_expect": true, "_note": "An attacker points a class's local server at an EXE in the Public folder", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{0b91a74b-ad7c-4a9d-b563-29eef9167172}\\LocalServer32\\(Default)", "Details": "C:\\Users\\Public\\svc.exe"},
  {"_expect": true, "_note": "An attacker links a system class to their own class with TreatAs", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{2155fee3-2419-4373-b102-6843707eb41f}\\TreatAs\\(Default)", "Details": "{9A3F1E52-7C4B-4D6A-8E21-3B5C0F7D2A64}"},
  {"_expect": true, "_note": "An attacker stores a remote scriptlet URL for a class served by scrobj.dll", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{9A3F1E52-7C4B-4D6A-8E21-3B5C0F7D2A64}\\ScriptletURL\\(Default)", "Details": "https://203.0.113.10/update.sct"},
  {"_expect": true, "_note": "A dropper hijacks the 32-bit view of a class", "EventType": "SetValue", "Image": "C:\\Users\\alice\\Downloads\\invoice.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\WOW6432Node\\CLSID\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\InprocServer32\\(Default)", "Details": "C:\\Users\\alice\\AppData\\Roaming\\msaa32.dll"},
  {"_expect": false, "_note": "The Contoso agent installer registers its shell extension machine-wide", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\msiexec.exe", "TargetObject": "HKLM\\SOFTWARE\\Classes\\CLSID\\{6E1A2C40-1F3B-4B8E-9D2A-5C7F0E3B9A12}\\InprocServer32\\(Default)", "Details": "C:\\Program Files\\Contoso\\Agent\\shellext.dll"},
  {"_expect": false, "_note": "The per-user OneDrive client registers its sync shell extension", "EventType": "SetValue", "Image": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{CB3D0F55-BC2C-4C1A-85ED-23ED75B5106B}\\InprocServer32\\(Default)", "Details": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\25.010.0119.0002\\FileSyncShell64.dll"},
  {"_expect": false, "_note": "Classic Teams, installed per user, registers its notification server", "EventType": "SetValue", "Image": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{3C4E1A27-8D5F-4B6E-9A0C-2F7D1E5B8C93}\\LocalServer32\\(Default)", "Details": "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe"},
  {"_expect": true, "_note": "A payload named OneDrive.exe in Downloads registers a DLL from Temp", "EventType": "SetValue", "Image": "C:\\Users\\alice\\Downloads\\OneDrive.exe", "TargetObject": "HKU\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\CLSID\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\InprocServer32\\(Default)", "Details": "C:\\Users\\alice\\AppData\\Local\\Temp\\msaa.dll"}
]
```
```yaml filter focus="8-20"
title: Per-user installers registering their own COM servers
logsource:
  product: windows
  category: registry_set
filter:
  rules:
    - 7c3e9a14-52d8-4b6f-a0e1-9d84c2f6b351 # COM server registered in the user class hive
  onedrive:
    Image|endswith:
      - '\AppData\Local\Microsoft\OneDrive\OneDrive.exe'
      - '\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe'
    Details|contains: '\AppData\Local\Microsoft\OneDrive\'
  teams_classic:
    Image|endswith: '\AppData\Local\Microsoft\Teams\current\Teams.exe'
    Details|contains: '\AppData\Local\Microsoft\Teams\'
  chrome_user:
    Image|contains: '\AppData\Local\Google\Chrome\Application\'
    Details|contains: '\AppData\Local\Google\Chrome\Application\'
  condition: not (onedrive or teams_classic or chrome_user)
```

Each exclusion needs the writer and the registered location to agree, which keeps the fake `OneDrive.exe` in `Downloads` alerting. Elastic's prebuilt detection for the same behaviour excludes `OneDrive.exe`, `OneDriveSetup.exe`, `FileSyncConfig.exe`, `Teams.exe` and `MicrosoftEdgeUpdate.exe`, plus signers such as Google, Brave, Opera, Slack and Spotify. That's a good list to stack your own 30 days of events against. Build the filter from what you find instead of copying it. `TreatAs` writes carry a CLSID in `Details`, which none of these pairs can match.

## Hunting shadowed CLSIDs

Hunt for the hijack on disk too, as the registry write happens once and the forwarder may have been down that day. Attackers pick a CLSID that exists in `HKLM`, is missing from `HKCU` and is created often, so that their DLL loads at each logon while the user sees no breakage. Researchers find them by filtering Process Monitor on `HKCU\Software\Classes\CLSID` lookups that return `NAME NOT FOUND`, and you can run the same capture on a gold image to learn which classes your build exposes. The PowerShell below lists the signed-in user's classes that shadow a machine-wide one, from the live response shell of your EDR (endpoint detection and response) tool.

```powershell
Get-ChildItem 'HKCU:\Software\Classes\CLSID' -ErrorAction SilentlyContinue |
  Where-Object { Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$($_.PSChildName)" } |
  ForEach-Object {
    foreach ($sub in 'InprocServer32', 'LocalServer32', 'TreatAs') {
      $key = Join-Path $_.PSPath $sub
      if (Test-Path $key) {
        [pscustomobject]@{ CLSID = $_.PSChildName; Subkey = $sub; Value = (Get-Item $key).GetValue('') }
      }
    }
  }
```

The checks below suit a scheduled hunt, and most of them read a source other than Sysmon event 13:

- Elastic's rule also watches `DelegateExecute` and `TypeLib` keys in the user hive. ATT&CK now lists the `TypeLib` variant, which points a type library at a remote script through the `script:` moniker, so add `\TypeLib\` with `script:` in `Details` once your noise is under control.
- COM appends ` -Embedding` to the command line when it starts a `LocalServer32` program. A process in `AppData`, `Temp` or `Users\Public` whose command line ends in `-Embedding` is a hijacked local server running, and you can catch it in process creation even on hosts whose registry events you don't collect.
- Microsoft documents that an administrator process on a host with UAC turned off ignores the per-user store. Under UAC, a hijack in `HKCU` reaches the user's own processes, so look for the DLL loading into `explorer.exe`, Office and browsers more than into services.
- `rundll32.exe -sta {CLSID}` and `rundll32.exe -localserver {CLSID}` start a class by its CLSID, and Atomic Red Team uses both to fire a hijack on demand. SigmaHQ's [Rundll32 Registered COM Objects](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_registered_com_objects.yml) covers it in process creation.
- A hijack of the AMSI class `{fdb00e52-a214-4aa1-8fba-4357bb0072ec}` breaks script scanning instead of adding persistence. Treat it like the other [Defender tampering](https://detection.studio/docs/deeper/defender-tampering) signals.
- If your EDR records the writer's signature, as Elastic Defend does with `process.code_signature`, exclude by signer there. Sysmon event 13 has no signer field, so the filter above pairs paths.

COM hijacks sit beside [Run keys](https://detection.studio/docs/deeper/run-keys), [scheduled tasks](https://detection.studio/docs/deeper/scheduled-tasks) and [WMI subscriptions](https://detection.studio/docs/deeper/wmi-subscriptions) as user-level autostarts. When this alert fires, check the host for the others too.

## Prevention and testing

ATT&CK lists no mitigation for this technique, because users are supposed to be able to write to their own class hive. An App Control for Business policy that covers DLLs is the closest you'll get. The hijacked key still exists, but the process refuses to load an unapproved library from it.

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) registers a DLL for the same MSAA class as the first event above, so the fixed rule should alert on the `InprocServer32` write.

```powershell
$guid = '48117158-d7be-441b-bc6a-d9e36e47b52b'
Invoke-AtomicTest T1546.015 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1546.015 -TestGuids $guid
Invoke-AtomicTest T1546.015 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [COM Hijacking - InprocServer32](https://detection.studio/labs/replay?test=T1546.015-1), 0:14 video | 4, up to high |
| [COM Hijacking with RunDLL32 (Local Server Switch)](https://detection.studio/labs/replay?test=T1546.015-3), 0:14 video | 3, up to high |
| [COM hijacking via TreatAs](https://detection.studio/labs/replay?test=T1546.015-4), 0:14 video | 7, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [COM Object Hijacking Via Modification Of Default System CLSID Default Value](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_persistence_com_hijacking_builtin.yml) | SigmaHQ/sigma | Experimental. Fifteen system CLSIDs seen in Knotweed, RomCom and ForumTroll reports, pointed at user folders |
| [COM Hijacking via TreatAs](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_treatas_persistence.yml) | SigmaHQ/sigma | Any `TreatAs` default value in either hive, with Office and `msiexec` excluded |
| [Potential COM Object Hijacking Via TreatAs Subkey - Registry](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_persistence_com_key_linking.yml) | SigmaHQ/sigma | `TreatAs` under `HKU` only, with regression test data |
| [Potential Persistence Via Scrobj.dll COM Hijacking](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_persistence_scrobj_dll.yml) | SigmaHQ/sigma | `InprocServer32` set to `scrobj.dll`, the setup for the `ScriptletURL` variant |
| [Potential PSFactoryBuffer COM Hijacking](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_persistence_comhijack_psfactorybuffer.yml) | SigmaHQ/sigma | The PSFactoryBuffer class used by RomCom, set to anything but `ActXPrxy.dll` |
| [Potential AMSI COM Server Hijacking](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_amsi_com_hijack.yml) | SigmaHQ/sigma | The AMSI class set to anything but `amsi.dll`, which turns scanning off |
| [Rundll32 Registered COM Objects](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_registered_com_objects.yml) | SigmaHQ/sigma | `rundll32 -sta` and `-localserver` starting a class by CLSID |

Each row comes from SigmaHQ, as the other repositories searched for this page had no COM hijacking rules.

## References

- [ESET: Update WinRAR tools now, RomCom and others exploiting zero-day vulnerability](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [Kaspersky: ForumTroll and Dante spyware](https://securelist.com/forumtroll-apt-hacking-team-dante-spyware/117851/)
- [Microsoft: Untangling KNOTWEED](https://www.microsoft.com/security/blog/2022/07/27/untangling-knotweed-european-private-sector-offensive-actor-using-0-day-exploits/)
- [SpecterOps: Revisiting COM Hijacking](https://specterops.io/blog/2025/05/28/revisiting-com-hijacking/)
- [VirusTotal: COM objects hijacking](https://blog.virustotal.com/2024/03/com-objects-hijacking.html)
- [bohops: Abusing the COM Registry Structure, Part 2](https://bohops.com/2018/08/18/abusing-the-com-registry-structure-part-2-loading-techniques-for-evasion-and-persistence/)
- [Elastic: Component Object Model Hijacking rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/persistence_suspicious_com_hijack_registry.toml)
- [Microsoft: Merged view of HKEY_CLASSES_ROOT](https://github.com/MicrosoftDocs/win32/blob/docs/desktop-src/SysInfo/merged-view-of-hkey-classes-root.md)
- [Atomic Red Team: T1546.015](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1546.015/T1546.015.md)
- [ATT&CK T1546.015: Component Object Model Hijacking](https://attack.mitre.org/techniques/T1546/015/)
