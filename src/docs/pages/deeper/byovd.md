---
icon: shield
title: Vulnerable driver loads
description: Catch an attacker who installs a signed but vulnerable kernel driver to kill EDR or read protected memory.
badges: ["Sysmon 6", "7045", "T1068", "filters"]
attack: ["T1068", "T1543.003", "T1685"]
---

> [!TIP] Do this
> 1. Alert on Sysmon event 6 when a driver's hash is on the [LOLDrivers](https://www.loldrivers.io/) list, and regenerate that list from the project on a schedule instead of copying it once.
> 2. Alert separately on any driver loaded from a user-writable folder such as `C:\Windows\Temp` or `C:\Users\`, whatever its hash.
> 3. Exclude vendor drivers by path and signer together in a [filter file](/docs/pipelines/filters), and turn on Microsoft's vulnerable driver blocklist where your hardware allows it.

## Signed drivers with known bugs

Windows only loads kernel drivers that carry a valid signature, so an attacker who wants to run code in the kernel brings a legitimate driver with a known flaw instead of writing their own. `RTCore64.sys` from MSI Afterburner, Dell's `dbutil_2_3.sys` and Gigabyte's `gdrv.sys` all expose read and write access to kernel memory to any process that can open them. Ransomware crews use them to remove EDR (endpoint detection and response) callbacks and terminate the agent before they encrypt, which means this is often the last alert you get from the host.

Loading a driver needs administrator rights, so you'll see this technique late in an intrusion. The operator copies the driver to disk, registers it as a kernel service and starts it, and each step leaves something behind:

| Step | Command | Evidence |
| --- | --- | --- |
| Register the driver | `sc.exe create RTCore64 binPath= C:\Windows\Temp\RTCore64.sys type= kernel` | Process creation, then System event 7045 with a kernel-mode service type |
| Start it | `sc.exe start RTCore64` | Process creation |
| The kernel loads it | none | Sysmon event 6 with `ImageLoaded`, `Hashes`, `Signed` and `Signature` |

You should build on Sysmon event 6, as it fires however the driver was registered. An operator who calls `NtLoadDriver` from their own tool after writing the service key into the registry skips `sc.exe` and event 7045, but the kernel still reports the load.

## Common rule failures

The first rule you'll probably write matches the driver's file name, as SigmaHQ's [Vulnerable Driver Load By Name](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_drivers_names.yml) does.

```sigma live exercise targets="splunk,esql@ecs_windows" focus="6-12"
title: Vulnerable driver loaded
logsource:
  product: windows
  category: driver_load
detection:
  selection:
    ImageLoaded|endswith:
      - '\RTCore64.sys'
      - '\dbutil_2_3.sys'
      - '\gdrv.sys'
      - '\procexp.sys'
      - '\iqvw64e.sys'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An operator loads MSI Afterburner's driver from the temp folder", "ImageLoaded": "C:\\Windows\\Temp\\RTCore64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The same driver renamed to look like a Windows security filter", "ImageLoaded": "C:\\Windows\\Temp\\mssecflt64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "A driver not on any list, loaded from a user profile", "ImageLoaded": "C:\\Users\\Public\\Libraries\\hwmon.sys", "Hashes": "MD5=0f1e2d3c4b5a69788796a5b4c3d2e1f0", "Signed": "true", "Signature": "Example Hardware Co.", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "Windows loads the network driver at boot", "ImageLoaded": "C:\\Windows\\System32\\drivers\\ndis.sys", "Hashes": "MD5=8f0b1a7c6d5e4f3a2b1c0d9e8f7a6b5c", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"}
]
```

Renaming the file costs the operator nothing, and the second and third events get through. Before reading on, try to rewrite the rule so it matches the renamed driver by its content and any driver loaded from a folder a normal user can write to.

## How to fix it

The fixed rule has two selections. The first matches hashes from LOLDrivers, as SigmaHQ's [Vulnerable Driver Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_drivers.yml) does with several thousand of them, and a rename cannot change a hash. The second needs no list at all: a legitimate installer puts drivers in `System32\drivers` or the driver store, so a driver loaded from `Temp`, `ProgramData` or a user profile is worth a look whatever it is.

Say your hardware team uses a vendor flashing tool that loads its own driver from `C:\ProgramData\ExampleHW\`. The filter excludes that path only when the signer matches as well, because an attacker can write to `ProgramData` but cannot sign a driver as the vendor.

```sigma live targets="splunk,esql@ecs_windows" focus="7-16"
title: Vulnerable or out-of-place driver loaded
id: 2f7a4c18-9e3b-4d65-a0c7-5b8e1d6f3a29
logsource:
  product: windows
  category: driver_load
detection:
  selection_known_vulnerable:
    Hashes|contains:
      - 'MD5=2d8e4f38b36c334d0a32a7324832501d'
  selection_writable_path:
    ImageLoaded|contains:
      - '\Windows\Temp\'
      - '\Users\'
      - '\ProgramData\'
      - '\AppData\'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An operator loads MSI Afterburner's driver from the temp folder", "ImageLoaded": "C:\\Windows\\Temp\\RTCore64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The same driver renamed to look like a Windows security filter", "ImageLoaded": "C:\\Windows\\Temp\\mssecflt64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "A driver not on any list, loaded from a user profile", "ImageLoaded": "C:\\Users\\Public\\Libraries\\hwmon.sys", "Hashes": "MD5=0f1e2d3c4b5a69788796a5b4c3d2e1f0", "Signed": "true", "Signature": "Example Hardware Co.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "A gamer's MSI Afterburner install loads the vulnerable driver from Program Files", "ImageLoaded": "C:\\Program Files (x86)\\MSI Afterburner\\RTCore64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "Windows loads the network driver at boot", "ImageLoaded": "C:\\Windows\\System32\\drivers\\ndis.sys", "Hashes": "MD5=8f0b1a7c6d5e4f3a2b1c0d9e8f7a6b5c", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "The hardware team's flashing tool loads its signed driver", "ImageLoaded": "C:\\ProgramData\\ExampleHW\\flash64.sys", "Hashes": "MD5=7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d", "Signed": "true", "Signature": "Example Hardware Co.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "An attacker drops a different signed driver at the flashing tool's path", "ImageLoaded": "C:\\ProgramData\\ExampleHW\\flash64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"}
]
```
```yaml filter focus="8-11"
title: Contoso hardware flashing driver
logsource:
  product: windows
  category: driver_load
filter:
  rules:
    - 2f7a4c18-9e3b-4d65-a0c7-5b8e1d6f3a29 # Vulnerable or out-of-place driver loaded
  selection:
    ImageLoaded: 'C:\ProgramData\ExampleHW\flash64.sys'
    Signature: 'Example Hardware Co.'
    SignatureStatus: 'Valid'
  condition: not selection
```

The rule above carries one hash so it stays readable, and in a real deployment you should generate `selection_known_vulnerable` from the LOLDrivers data in CI, the way the [CI page](/docs/ci) builds and tests rules, so new entries arrive without anyone editing YAML by hand.

The MSI Afterburner event is a true positive even though a user installed it. That driver gives any local process kernel read and write, whoever installed it, so you should send hash matches from `Program Files` to the vulnerability management queue instead of excluding them, and keep the page for drivers loaded from writable folders.

## Red team variations

| Variation | Effect | What still catches it |
| --- | --- | --- |
| Rename the driver | Name rules miss it | The hash selection |
| Use a vulnerable driver that is not on LOLDrivers yet | The hash selection misses it | The writable-path selection, unless they also copy it into `System32\drivers` |
| Copy the driver into `C:\Windows\System32\drivers\` first | The writable-path selection misses it | The hash selection, and a file creation by a non-installer process in that folder |
| Register the service through the registry and call `NtLoadDriver` | No `sc.exe`, no event 7045 | Sysmon event 6, plus a registry write to `HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath` |

Check Point Research reported a campaign that used more than 2,500 distinct builds of a legacy Truesight.sys driver (version 2.0.2) from Adlice's RogueKiller to kill security processes. That version stayed off Microsoft's blocklist through the policy exception for drivers signed before 29 July 2015, until Microsoft added it in December 2024. A hash list can't keep up with thousands of builds of one signed driver. You should hunt by the driver's original file name and version in your EDR's image metadata as well, and keep the writable-path selection whatever your hash list holds.

A capable team combines the second and third rows: a driver missing from LOLDrivers, placed where Windows keeps its own. That leaves you the kernel service creation, so keep a process rule on `sc.exe` as a cheap second layer. It matches `kernel` and `create` separately because LOLDrivers documents the command as `type=kernel` with no space, while Microsoft's `sc.exe` help writes `type= kernel`, and a rule that copies either spelling misses the other.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="10-14"
title: Kernel driver service created with sc
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\sc.exe'
    - OriginalFileName: 'sc.exe'
  selection_cli:
    CommandLine|contains|all:
      - 'create'
      - 'binPath'
      - 'type='
      - 'kernel'
  condition: all of selection_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "The command as LOLDrivers documents it for RTCore64", "Image": "C:\\Windows\\System32\\sc.exe", "OriginalFileName": "sc.exe", "CommandLine": "sc.exe create RTCore64.sys binPath=C:\\windows\\temp\\RTCore64.sys type=kernel"},
  {"_expect": true, "_note": "The same command with the spacing from the sc help text", "Image": "C:\\Windows\\System32\\sc.exe", "OriginalFileName": "sc.exe", "CommandLine": "sc.exe create mssecflt64 binPath= C:\\Windows\\Temp\\mssecflt64.sys type= kernel start= demand"},
  {"_expect": false, "_note": "An administrator creates a normal user-mode service", "Image": "C:\\Windows\\System32\\sc.exe", "OriginalFileName": "sc.exe", "CommandLine": "sc.exe create ContosoAgent binPath= \"C:\\Program Files\\Contoso\\agent.exe\" start= auto"}
]
```

Sophos reports that attackers still use the Terminator tool and its open-source variants, which [load the Zemana drivers `zam64.sys` or `zamguard64.sys`](https://www.sophos.com/en-us/blog/itll-be-back-attackers-still-abusing-terminator-tool-and-variants). Cisco Talos adds `viragt64.sys` from the VirIT antivirus, which Kasseika ransomware operators abused in January 2024 to stop a list of 991 processes.

## Severity and prevention

Detection here is a backstop. Microsoft's vulnerable driver blocklist, on by default with memory integrity (HVCI) on Windows 11, refuses many of these drivers before they load, and Defender's attack surface reduction rule for abused vulnerable signed drivers blocks writes of known ones. Neither covers an unreported driver. Microsoft updates the built-in blocklist with each major Windows release, typically once or twice a year, so it trails LOLDrivers by months. You can deploy the current blocklist XML as an App Control for Business policy in audit mode, and every driver it would have stopped then appears in the `Microsoft-Windows-CodeIntegrity/Operational` log. Treat a blocked load as an alert too: event 3077 (policy block) or 3023 (revoked driver) means someone with administrator rights tried to load a kernel driver and failed, and the next attempt will use a different one. SigmaHQ's CodeIntegrity rules in the table below cover both.

The hash and writable-path rule belongs at high with a page, because the next thing the operator does with a kernel primitive is blind your EDR, and the `sc.exe` rule at medium as context for it.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Driver Load From A Temporary Directory](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_susp_temp_use.yml) | SigmaHQ/sigma | Any driver from a `\Temp\` path, a narrower form of this page's writable-path selection |
| [CodeIntegrity - Blocked Image/Driver Load For Policy Violation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/code_integrity/win_codeintegrity_enforced_policy_block.yml) | SigmaHQ/sigma | Event 3077, a load the blocklist or an App Control policy stopped |
| [CodeIntegrity - Blocked Driver Load With Revoked Certificate](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/code_integrity/win_codeintegrity_revoked_driver_blocked.yml) | SigmaHQ/sigma | Event 3023, a driver Microsoft has revoked |
| [Vulnerable WinRing0 Driver Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_winring0_driver.yml) | SigmaHQ/sigma | One signed driver by name and imphash, which the rule says XMRig miners and other malware load |
| [RTCore Suspicious Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_rtcore64_service_install.yml) | SigmaHQ/sigma | Event 7045 for the `RTCore64` service name, trivial to rename |
| [Windows Vulnerable Driver Blocklist Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_vulnerable_driver_blocklist_disable.yml) | SigmaHQ/sigma | Experimental. `VulnerableDriverBlocklistEnable` set to 0, turning the blocklist off through the registry |
| [Vulnerable Driver Blocklist Registry Tampering Via CommandLine](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_vulnerable_driver_blocklist_registry_tampering.yml) | SigmaHQ/sigma | Experimental. The same change made with `reg.exe` or PowerShell |

## References

- [LOLDrivers: Living Off The Land Drivers](https://www.loldrivers.io/)
- [SigmaHQ: Vulnerable Driver Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_drivers.yml)
- [SigmaHQ: Vulnerable Driver Load By Name](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_drivers_names.yml)
- [SigmaHQ: New Service Creation Using Sc.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sc_create_service.yml)
- [Microsoft: Recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- [ATT&CK T1068: Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/)
- [Check Point Research: Large-scale exploitation of a legacy driver](https://research.checkpoint.com/2025/large-scale-exploitation-of-legacy-driver/)
- [Microsoft Defender Experts: Strategies to monitor and prevent vulnerable driver attacks](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/strategies-to-monitor-and-prevent-vulnerable-driver-attacks/4103985)
- [Sophos: AuKill EDR killer malware abuses Process Explorer driver](https://www.sophos.com/en-us/blog/aukill-edr-killer-malware-abuses-process-explorer-driver)
- [Sophos: It'll be back, attackers still abusing Terminator tool and variants](https://www.sophos.com/en-us/blog/itll-be-back-attackers-still-abusing-terminator-tool-and-variants)
- [Sophos: EDR kill shifter](https://www.sophos.com/en-us/blog/edr-kill-shifter)
- [SentinelOne: Bring your own vulnerable driver, how EDR killing became an industry](https://www.sentinelone.com/blog/bring-your-own-vulnerable-driver-how-edr-killing-became-an-industry/)
- [Cisco Talos: Exploring vulnerable Windows drivers](https://blog.talosintelligence.com/exploring-vulnerable-windows-drivers/)
