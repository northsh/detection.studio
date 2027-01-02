# Accessibility feature backdoors

> Catch the sticky keys and Utilman backdoor, set through an Image File Execution Options debugger or by replacing the binary.

Source: https://detection.studio/docs/deeper/accessibility-features

> [!TIP] Page summary
> - Alert on a `Debugger` value under Image File Execution Options for every accessibility binary, not only `sethc.exe` and `utilman.exe`.
> - Add a process rule for a shell started by `winlogon.exe`, and for an accessibility binary whose `OriginalFileName` is a shell.
> - Run both at critical severity with no filter file.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows registry values](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-13-registryevent-value-set) | Sysmon event 13: a process sets a registry value under a path the configuration includes | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 13 for the keys below, or an EDR sensor |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `OriginalFileName`. |

## SYSTEM shell at logon

If you suspect someone opened a SYSTEM shell at the Windows logon screen, a search for successful logons can come up empty. Replacing an accessibility tool with `cmd.exe` lets someone open that shell without a password or a logon event.

Seven of these tools can start before anyone signs in, and SigmaHQ adds an eighth, `HelpPane.exe`, to its list. Sticky keys (`sethc.exe`) opens after five presses of Shift, `utilman.exe` behind the Ease of Access button, and `osk.exe`, `Magnify.exe`, `Narrator.exe`, `DisplaySwitch.exe` and `AtBroker.exe` from the same menu or a shortcut. `winlogon.exe`, or the `utilman.exe` it started, runs them as SYSTEM, so the swap works at the lock screen of any host the operator can reach over Remote Desktop.

The swap is either a `Debugger` value in the registry or a `cmd.exe` copied over the binary. The registry route is the quiet one. It sets the value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe`, which tells Windows to start the debugger with the original command line as its argument. The older route takes ownership of `C:\Windows\System32\sethc.exe` and copies `cmd.exe` over it. Both need administrator rights, so operators use it to get back into a host they already own. It suits servers exposed to Remote Desktop, where it outlives every password reset.

Network Level Authentication blunts the RDP half and leaves console sessions exposed. The [prevention section](#prevention-and-testing) covers the setting.

## Common rule failures

A registry rule limited to `sethc.exe` and `utilman.exe`, the two binaries every write-up mentions, misses the other six accessibility tools.

```sigma live exercise focus="7-10"
title: Accessibility binary debugger set
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith:
      - '\Image File Execution Options\sethc.exe\Debugger'
      - '\Image File Execution Options\utilman.exe\Debugger'
  condition: selection
level: critical
```
```json events
[
  {"_expect": true, "_note": "An operator points sticky keys at cmd with reg add", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "An operator points the Ease of Access button at PowerShell", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\utilman.exe\\Debugger", "Details": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
  {"_expect": true, "_note": "An operator hijacks the on-screen keyboard instead", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\osk.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "An operator hijacks the Windows+P display switcher, which opens from the logon screen", "EventType": "SetValue", "Image": "C:\\Windows\\regedit.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\DisplaySwitch.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": false, "_note": "A developer attaches the Visual Studio debugger to their own service", "EventType": "SetValue", "Image": "C:\\Windows\\regedit.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\contososvc.exe\\Debugger", "Details": "vsjitdebugger.exe"}
]
```

The on-screen keyboard and the display switcher get through. Before reading on, try to list every binary the logon screen can start and add them to the rule.

## How to fix it

> [!SUCCESS]- Show the answer
> SigmaHQ's [Sticky Key Like Backdoor Usage](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_event/registry_event_stickykey_like_backdoor.yml) lists eight names, adding `Magnify.exe`, `Narrator.exe`, `AtBroker.exe` and `HelpPane.exe`. Matching from `\Image File Execution Options\` onwards, without the `SOFTWARE\Microsoft` prefix, also catches the same value under `WOW6432Node`.

```sigma live focus="8-16"
title: Accessibility binary debugger set
id: 8c4f2d19-6a3e-4b07-9e51-7d2a0c6f8b14
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith:
      - '\Image File Execution Options\sethc.exe\Debugger'
      - '\Image File Execution Options\utilman.exe\Debugger'
      - '\Image File Execution Options\osk.exe\Debugger'
      - '\Image File Execution Options\Magnify.exe\Debugger'
      - '\Image File Execution Options\Narrator.exe\Debugger'
      - '\Image File Execution Options\DisplaySwitch.exe\Debugger'
      - '\Image File Execution Options\AtBroker.exe\Debugger'
      - '\Image File Execution Options\HelpPane.exe\Debugger'
  condition: selection
level: critical
```
```json events
[
  {"_expect": true, "_note": "An operator points sticky keys at cmd with reg add", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "An operator points the Ease of Access button at PowerShell", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\utilman.exe\\Debugger", "Details": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
  {"_expect": true, "_note": "An operator hijacks the on-screen keyboard instead", "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\osk.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "An operator hijacks the Windows+P display switcher, which opens from the logon screen", "EventType": "SetValue", "Image": "C:\\Windows\\regedit.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\DisplaySwitch.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": true, "_note": "An operator sets the debugger in the 32-bit view of the key", "EventType": "SetValue", "Image": "C:\\Windows\\SysWOW64\\reg.exe", "TargetObject": "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\Magnify.exe\\Debugger", "Details": "C:\\Windows\\System32\\cmd.exe"},
  {"_expect": false, "_note": "A developer attaches the Visual Studio debugger to their own service", "EventType": "SetValue", "Image": "C:\\Windows\\regedit.exe", "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\contososvc.exe\\Debugger", "Details": "vsjitdebugger.exe"}
]
```

The converted query in the `kusto@microsoft_xdr` tab matches nothing in Defender. A hand-written one is the safer route. Defender keeps the value name in `RegistryValueName`, and the pipeline leaves `\Debugger` on the end of `RegistryKey`, which is the same gap [Run keys](https://detection.studio/docs/deeper/run-keys) shows.

```kusto
// Hand-written, not converter output
DeviceRegistryEvents
| where RegistryValueName =~ "Debugger"
| where RegistryKey has "Image File Execution Options"
| where RegistryKey has_any ("sethc.exe", "utilman.exe", "osk.exe", "Magnify.exe", "Narrator.exe", "DisplaySwitch.exe", "AtBroker.exe", "HelpPane.exe")
```

Leave the registry rule without a filter file. Any exclusion you add would name a binary or a writer the operator can copy. SigmaHQ lists the false positives for the same names as unlikely.

## Replacing the binary

An operator who expects the registry rule copies the binary instead, which writes no registry value at all. The process rule below covers that and the debugger route at the moment the backdoor is used. A debugger hijack shows up as a shell whose parent is `winlogon.exe`. The rule keys on that parent and the shell's image alone, because the operator chooses the debugger's command line and can leave the accessibility binary out of it, and `winlogon.exe` has no ordinary reason to start a shell. The approach is close to SigmaHQ's [Sticky Key Like Backdoor Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_sticky_key_like_backdoor_execution.yml). A replaced binary keeps the name `sethc.exe` on disk, but Sysmon reads `OriginalFileName` from the file's version resource, which still says `Cmd.Exe`.

```sigma live focus="6-13,14-27"
title: Accessibility backdoor used at the logon screen
logsource:
  product: windows
  category: process_creation
detection:
  selection_debugger:
    ParentImage|endswith: '\winlogon.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\rundll32.exe'
      - '\mshta.exe'
  selection_replaced:
    Image|endswith:
      - '\sethc.exe'
      - '\utilman.exe'
      - '\osk.exe'
      - '\Magnify.exe'
      - '\Narrator.exe'
      - '\DisplaySwitch.exe'
      - '\AtBroker.exe'
      - '\HelpPane.exe'
    OriginalFileName:
      - 'Cmd.Exe'
      - 'PowerShell.EXE'
  condition: 1 of selection_*
level: critical
```
```json events
[
  {"_expect": true, "_note": "Shift pressed five times at the logon screen starts cmd through the debugger value", "ParentImage": "C:\\Windows\\System32\\winlogon.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "C:\\Windows\\System32\\cmd.exe C:\\Windows\\System32\\sethc.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": true, "_note": "A cmd.exe copied over sethc.exe starts from the logon screen", "ParentImage": "C:\\Windows\\System32\\winlogon.exe", "Image": "C:\\Windows\\System32\\sethc.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "sethc.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": false, "_note": "A user turns on sticky keys at the logon screen on an untouched host", "ParentImage": "C:\\Windows\\System32\\winlogon.exe", "Image": "C:\\Windows\\System32\\sethc.exe", "OriginalFileName": "sethc.exe", "CommandLine": "sethc.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": false, "_note": "A user opens the on-screen keyboard from the Start menu", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\osk.exe", "OriginalFileName": "osk.exe", "CommandLine": "\"C:\\Windows\\System32\\osk.exe\"", "User": "CONTOSO\\alice"}
]
```

The copy itself is also visible, because `takeown` and `icacls` on a System32 binary are rare. The rule above covers more, since it fires however the file got there, including from an offline disk edit. The same IFEO key holds a second trick, `GlobalFlag` with a `SilentProcessExit` monitor, which runs a program when another one exits. SigmaHQ covers it in [Potential Persistence Via GlobalFlags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_persistence_globalflags.yml), and it belongs alongside these two.

## Severity

Treat both rules as critical. Changing the registry value or replacing the binary takes administrator rights, but anyone who reaches the logon screen can then get a SYSTEM shell without signing in.

If either rule fires, isolate the host before you review the logon events. Expect an intrusion or a red team exercise that the security operations centre should have heard about in advance.

The backdoor needs a logon screen to reach, and on a host behind NAT the operator often gets one through a reverse SSH tunnel to port 3389, which [RDP tunnelling](https://detection.studio/docs/deeper/rdp-tunnelling) detects.

## Hunting tips

An implant copied over `sethc.exe` gets past the process rule above, which lists only shells as replacements. Elastic's [Potential Modification of Accessibility Binaries](https://github.com/elastic/detection-rules/blob/main/rules/windows/persistence_priv_escalation_via_accessibility_features.toml) inverts the check. It alerts when `winlogon.exe` or `Utilman.exe` starts a SYSTEM process with an accessibility binary in its arguments. The process's original file name must fall outside a fixed list of the real ones. That catches the implant, or a renamed `rundll32`. Copy the list from the rule instead of writing your own, as it holds names you wouldn't guess, such as `utilman2.exe`, `ScreenMagnifier.exe` and `SR.exe`. The rule's `Utilman.exe` parent is worth copying too, so a tool started from the Ease of Access menu is covered.

Scanning your own exposed RDP hosts from outside finds a backdoor planted before your sensor was installed. Praetorian's write-up on its open-source Brutus scanner reports that it checks RDP logon screens for these backdoors. The figure it cites, about 1 in 1,000 internet-exposed RDP servers, goes back to a 2015 scan.

## Prevention and testing

Require Network Level Authentication on every host that accepts Remote Desktop. The client then has to sign in before it sees a logon screen, which leaves the physical or hypervisor console as the only way in. This reads the setting on one host, and `1` means it is on.

```powershell
Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication
```

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) below sets a `Debugger` value for `osk.exe`, `sethc.exe`, `utilman.exe` and four more, so expect the registry rule to alert for each one. Anyone at that logon screen has a SYSTEM shell until you clean up, so run it on an isolated test host.

```powershell
$guid = '3309f53e-b22b-4eb6-8fd2-a6cf58b355a9'
Invoke-AtomicTest T1546.008 -TestGuids $guid
Invoke-AtomicTest T1546.008 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Attaches Command Prompt as a Debugger to a List of Target Processes](https://detection.studio/labs/replay?test=T1546.008-1), 0:15 video | 4, up to critical |
| [Replace binary of sticky keys](https://detection.studio/labs/replay?test=T1546.008-2), 0:10 video | 3, up to critical |
| [Replace utilman.exe (Ease of Access Binary) with cmd.exe](https://detection.studio/labs/replay?test=T1546.008-6), 0:10 video | 3, up to critical |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Suspicious Debugger Registration Cmdline](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_registry_install_reg_debugger_backdoor.yml) | SigmaHQ/sigma | A command line that names the IFEO key and one of the eight accessibility binaries, for hosts without registry events |
| [Potential Privilege Escalation Using Symlink Between Osk and Cmd](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_mklink_osk_cmd.yml) | SigmaHQ/sigma | A third route, `mklink` pointing `osk.exe` at `cmd.exe` |
| [Suspicious Recursive Takeown](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_takeown_recursive_own.yml) | SigmaHQ/sigma | `takeown /f /r`, which only covers the recursive form of the ownership step before a binary swap |
| [File or Folder Permissions Modifications](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_file_permission_modifications.yml) | SigmaHQ/sigma | `icacls`, `cacls`, `attrib` and `takeown` permission changes, a hunting rule to scope to System32 paths |

## References

- [SigmaHQ: Sticky Key Like Backdoor Usage - Registry](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_event/registry_event_stickykey_like_backdoor.yml)
- [SigmaHQ: Sticky Key Like Backdoor Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_sticky_key_like_backdoor_execution.yml)
- [SigmaHQ: Persistence Via Sticky Key Backdoor](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_sticky_keys_replace.yml)
- [SigmaHQ: Potential Persistence Via GlobalFlags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_persistence_globalflags.yml)
- [ATT&CK T1546.008: Accessibility Features](https://attack.mitre.org/techniques/T1546/008/)
- [ATT&CK T1546.012: Image File Execution Options Injection](https://attack.mitre.org/techniques/T1546/012/)
- [Elastic: Potential Modification of Accessibility Binaries](https://github.com/elastic/detection-rules/blob/main/rules/windows/persistence_priv_escalation_via_accessibility_features.toml)
- [Praetorian: Et Tu, RDP? Detecting sticky keys backdoors with Brutus](https://www.praetorian.com/blog/rdp-sticky-keys-backdoor-brutus/)
- [Alert Logic: Windows Sticky Keys Utilman Registry cmd.exe Backdoor](https://support.alertlogic.com/hc/en-us/articles/360007307931-Windows-Sticky-Keys-Utilman-Registry-cmd-exe-Backdoor)
