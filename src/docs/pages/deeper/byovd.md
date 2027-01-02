---
icon: shield
title: Vulnerable driver loads
description: Catch an attacker who installs a signed but vulnerable kernel driver to kill EDR or read protected memory.
badges: ["Sysmon 6", "7045", "T1068", "filters"]
attack: ["T1068", "T1543.003", "T1685"]
---

> [!TIP] Page summary
> - Alert on Sysmon event 6 when a driver's hash is on the [LOLDrivers](https://www.loldrivers.io/) list, and regenerate that list from the project on a schedule instead of copying it once.
> - Alert separately on any driver loaded from a user-writable folder such as `C:\Windows\Temp` or `C:\Users\`, whatever its hash.
> - Exclude vendor drivers by path and signer together in a [filter file](/docs/filtering), and turn on Microsoft's vulnerable driver blocklist where your hardware allows it.

A driver installed with legitimate software can pose the same risk as a copy an intruder brings to the machine. A valid signature tells you who signed it. To decide whether to wake the incident team or ask someone to update the software, you'll need to know which version loaded and where Windows found it.

Start with the driver load itself, then look for evidence of how the file got there. The driver load may still be visible even if you can't find the process events you expected to accompany registration.

## Logs to collect

<LogsToCollect />

## Signed drivers with known bugs

Attackers who want code in the kernel bring a signed driver with a known flaw, as 64-bit Windows refuses unsigned drivers by default. `RTCore64.sys` from MSI Afterburner, Dell's `dbutil_2_3.sys` and Gigabyte's `gdrv.sys` all expose read and write access to kernel memory to any process that can open them. Ransomware crews use them to remove EDR (endpoint detection and response) callbacks and terminate the agent before they encrypt, so this is often the last alert you get from the host.

By the time a driver loads, an intruder already has administrator rights. This usually puts the alert late in an intrusion. Look for evidence of each step in the table below, from copying the driver to disk to registering it as a kernel service and starting it.

| Step | Command | Evidence |
| --- | --- | --- |
| Register the driver | `sc.exe create RTCore64 binPath= C:\Windows\Temp\RTCore64.sys type= kernel` | Process creation, then System event 7045 with a kernel-mode service type |
| Start it | `sc.exe start RTCore64` | Process creation |
| The kernel loads it | none | Sysmon event 6 with `ImageLoaded`, `Hashes`, `Signed` and `Signature` |

Build on Sysmon event 6, as it fires however the driver was registered. An operator who calls `NtLoadDriver` from their own tool after writing the service key into the registry skips `sc.exe` and event 7045, but the kernel still reports the load.

## Common rule failures

A first rule usually matches the driver's file name, as SigmaHQ's [Vulnerable Driver Load By Name](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_drivers_names.yml) does.

```sigma live exercise focus="6-12"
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

Compare the file names in the second and third events with the names the rule expects. The rule misses both events. Before reading on, try to match the renamed driver by its contents and catch any driver loaded from a folder an ordinary user can write to.

## How to fix it

> [!SUCCESS]- Show the answer
> Match the driver's hash and the folder it loads from. The first selection holds hashes from LOLDrivers, as SigmaHQ's [Vulnerable Driver Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/driver_load/driver_load_win_vuln_drivers.yml) does with several thousand of them, and a rename cannot change a hash. The second needs no list. Installers normally put drivers in `System32\drivers`, the driver store or `Program Files`, so any driver loaded from `Temp`, `ProgramData` or a user profile should be investigated.
>
> Say your hardware team uses a vendor flashing tool that loads its own driver from `C:\ProgramData\ExampleHW\`. The filter excludes that path only when the signer matches as well, because an attacker can write to `ProgramData` but cannot sign a driver as the vendor.

```sigma live focus="7-16"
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

Generate `selection_known_vulnerable` from the LOLDrivers data in CI, so new entries arrive without anyone editing YAML by hand. The [CI page](/docs/detection-as-code/deployment) shows how to build and test rules that way, and the rule above carries one hash so it stays readable.

The MSI Afterburner event is still a true positive. It identifies a driver that lets local processes read and write kernel memory, even when the driver arrived as part of a legitimate software installation. You can address that exposure by sending hash matches from `Program Files` to vulnerability management. Keep paging for drivers loaded from writable folders, where you have more reason to suspect misuse.

## Red team variations

| Variation | Effect | What still catches it |
| --- | --- | --- |
| Rename the driver | Name rules miss it | The hash selection |
| Use a vulnerable driver that is not on LOLDrivers yet | The hash selection misses it | The writable-path selection, unless they also copy it into `System32\drivers` |
| Copy the driver into `C:\Windows\System32\drivers\` first | The writable-path selection misses it | The hash selection, and a file creation by a non-installer process in that folder |
| Register the service through the registry and call `NtLoadDriver` | No `sc.exe`, no event 7045 | Sysmon event 6, plus a registry write to `HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath` |

A hash list can't keep up with thousands of builds of one signed driver. Check Point Research reported a campaign that used more than 2,500 distinct builds of a legacy Truesight.sys driver (version 2.0.2) from Adlice's RogueKiller to kill security processes. That version stayed off Microsoft's blocklist through the policy exception for drivers signed before 29 July 2015, until Microsoft added it in December 2024. Hunt by the driver's original file name and version in your EDR's image metadata as well, and keep the writable-path selection whatever your hash list holds.

A capable team combines the second and third rows: a driver missing from LOLDrivers, placed where Windows keeps its own. That leaves you the kernel service creation, so keep a process rule on `sc.exe` as a cheap second layer. It matches `kernel` and `create` separately because LOLDrivers documents the command as `type=kernel` with no space, while Microsoft's `sc.exe` help writes `type= kernel`. A rule that copies either spelling misses the other.

```sigma live focus="10-14"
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

## Severity and prevention

Many of the drivers you're looking for may already be on Microsoft's vulnerable driver blocklist, enabled by default since the Windows 11 2022 update. Defender's attack surface reduction rule for abused vulnerable signed drivers can also block a known driver when someone writes it to disk. Neither covers an unreported flaw.

Microsoft updates the blocklist quarterly and distributes it with the monthly Windows updates. You can find out which of the drivers in use on your own machines would have been blocked by deploying the current XML as an App Control for Business policy in audit mode and checking the results in the `Microsoft-Windows-CodeIntegrity/Operational` log.

Blocked loads deserve investigation too. Event 3077 records a policy block and 3023 a revoked driver. In either case, someone with administrator rights attempted a load that failed. Check for further attempts, including loads of other drivers. SigmaHQ's CodeIntegrity rules in the table below cover both events.

A matching driver in a writable folder warrants a high-severity page because you may soon lose visibility from the EDR agent. Keep the `sc.exe` rule at medium to give whoever investigates the load some context.

## Testing the rules

Register a driver that doesn't exist and delete it again without starting it. Nothing reaches the kernel, and the `sc.exe` rule should alert on the first line.

```powershell
sc.exe create sigma-test binPath= C:\Windows\Temp\sigma-test.sys type= kernel
sc.exe delete sigma-test
```

The driver rule needs a real load. Atomic Red Team's [T1068 test](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1068/T1068.md) loads a vulnerable Intel driver, so run it only on a machine you can wipe. It loads from the `ExternalPayloads` folder beside the atomics, which isn't one of the paths in the rule, and the rule above carries only the RTCore64 hash. Add `MD5=c796a92a66ec725b7b7febbdc13dc69b`, or generate the full list, before you expect an alert.

## Recordings in Labs

<LabsRecordings tests="T1068-2" />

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
