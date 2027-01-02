# ISO and LNK delivery

> Catch disk images and shortcut files that deliver a payload around Mark of the Web, from the mount to the LOLBin the shortcut starts.

Source: https://detection.studio/docs/deeper/iso-lnk-delivery

A user opens a disk image and double-clicks a shortcut inside it. To look for signs that the shortcut started a program, check the working directory in the process event.

> [!TIP] Page summary
> - Alert when a LOLBin such as `rundll32.exe` or `cmd.exe` starts with its working directory on any drive other than `C:`, and exclude your known data drives in a [filter file](https://detection.studio/docs/filtering).
> - Add a medium rule for the `.iso.lnk`, `.img.lnk` and `.vhd.lnk` files Windows writes to the Recent folder when a user opens an image.
> - Block automatic mounting of ISO and VHD files by file association on machines whose users do not need it.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `CurrentDirectory`. |
| [Windows file creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-11-filecreate) | Sysmon event 11: a process creates a file or overwrites an existing one, in a path the configuration includes | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 11, or an EDR sensor |

## Images, shortcuts and Mark of the Web

Files inside a mounted disk image historically did not inherit the Mark of the Web, so a payload in an ISO skipped the checks that read it. The mark is a `Zone.Identifier` alternate data stream on a downloaded file, and SmartScreen, Office's macro block and the "are you sure" prompt all rely on it. An operator who wrapped a DLL and a shortcut in an ISO needed two double-clicks from the user, one on the image and one on the shortcut. Microsoft has closed some of these container gaps since 2022, but the delivery pattern stayed popular with loaders such as Bumblebee and IcedID because it still works on unpatched builds and against users who click through a single prompt.

Follow the two clicks through the endpoint events below. Different loaders leave the same sequence of traces.

| Step | Evidence | Where to look |
| --- | --- | --- |
| The user opens `invoice.iso` from Downloads or an Outlook attachment | `invoice.iso.lnk` written to the Recent folder | Sysmon event 11, `file_event` |
| Explorer mounts it as the next free drive letter, often `E:` | Event 4663 on `\Device\CdRom0\...` if removable storage auditing is on | Security log |
| The user clicks `invoice.lnk` inside the image | `rundll32.exe E:\data\x.dll,Start` or `cmd.exe /c start x.bat`, parent `explorer.exe`, working directory `E:\` | Sysmon event 1, `process_creation` |

The last row tells you which process to alert on. Its `CurrentDirectory` points to the mounted drive. The person who made the shortcut couldn't know which letter Windows would assign, so the shortcut usually relies on a relative path from the root of the image.

<Screenshot src="https://detection.studio/images/docs/iso-lnk-delivery/mounted-image.png" alt="File Explorer showing an image mounted as DVD Drive E with a hidden data folder and a shortcut named invoice with a PDF icon, next to the shortcut's Properties dialog whose target runs rundll32.exe on x.dll in the data folder" caption="The image mounts as drive E (1) with the payload in a hidden data folder (2). Explorer hides the .lnk extension, so the shortcut (3) reads as a PDF invoice, and its target (4) runs rundll32.exe on the DLL by a relative path." />

## Common rule failures

Images mount at `D:` or `E:` on most desktops in a lab, so the first version of the rule checks those two letters.

```sigma live exercise focus="15-18"
title: LOLBin started from a mounted image
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\cmd.exe'
      - '\mshta.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\msiexec.exe'
  selection_dir:
    CurrentDirectory|startswith:
      - 'D:\'
      - 'E:\'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "A Bumblebee-style shortcut runs a DLL from the image mounted at E", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe data\\x.dll,IternalJob", "CurrentDirectory": "E:\\"},
  {"_expect": true, "_note": "A laptop with an SD card in drive D mounts the image at F and the shortcut runs a batch file", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c start /min x.bat", "CurrentDirectory": "F:\\"},
  {"_expect": true, "_note": "A shortcut runs a VBScript through wscript from an image mounted at G", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\wscript.exe", "CommandLine": "wscript.exe //B readme.vbs", "CurrentDirectory": "G:\\"},
  {"_expect": false, "_note": "A user opens a command prompt from the Start menu", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "\"C:\\Windows\\System32\\cmd.exe\"", "CurrentDirectory": "C:\\Users\\alice\\"}
]
```

Two of the three images are missed because they mounted at a later letter. Before reading on, try to rewrite `selection_dir` so the rule matches any drive except `C:`, then think about which of your servers will start firing.

## How to fix it

> [!SUCCESS]- Show the answer
> The fixed rule excludes the system drive, so any other drive letter or network path matches. It follows SigmaHQ's [LOLBIN Execution From Abnormal Drive](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_lolbin_exec_from_non_c_drive.yml). It also excludes an empty or missing `CurrentDirectory`, because some endpoint detection and response (EDR) products do not record the field. A null value would otherwise fire on every LOLBin.
>
> The filter excludes one folder of scheduled batch jobs on the `D:` data drive of Contoso's application servers, the false positive SigmaHQ warns about. It applies only to those servers, so a workstation with an image mounted at `D:` still alerts.
>
> Mapped network drives are the other common source of false positives, on workstations. A user who runs a script or a departmental tool from a home drive such as `H:` starts it with `H:\` as the working directory. Exclude those by the folder that holds the tool instead of the drive letter, since an image can mount at `H:` too when the letter is free.

```sigma live focus="16-22"
title: LOLBin started from a mounted image
id: 6e2b9c41-7d8a-4f35-b1c6-3a9e0f2d5b78
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\cmd.exe'
      - '\mshta.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\msiexec.exe'
  filter_main_system_drive:
    CurrentDirectory|startswith: 'C:\'
  filter_main_empty:
    CurrentDirectory: ''
  filter_main_null:
    CurrentDirectory: null
  condition: selection_img and not 1 of filter_main_*
level: high
```
```json events
[
  {"_expect": true, "_note": "A Bumblebee-style shortcut runs a DLL from the image mounted at E", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe data\\x.dll,IternalJob", "CurrentDirectory": "E:\\", "Computer": "ws042.contoso.com"},
  {"_expect": true, "_note": "A laptop with an SD card in drive D mounts the image at F and the shortcut runs a batch file", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c start /min x.bat", "CurrentDirectory": "F:\\", "Computer": "lt017.contoso.com"},
  {"_expect": true, "_note": "A shortcut runs a VBScript through wscript from an image mounted at G", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\wscript.exe", "CommandLine": "wscript.exe //B readme.vbs", "CurrentDirectory": "G:\\", "Computer": "ws042.contoso.com"},
  {"_expect": false, "_note": "A user opens a command prompt from the Start menu", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "\"C:\\Windows\\System32\\cmd.exe\"", "CurrentDirectory": "C:\\Users\\alice\\", "Computer": "ws042.contoso.com"},
  {"_expect": false, "_note": "The nightly export job on an application server runs from its data drive", "ParentImage": "C:\\Windows\\System32\\svchost.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c export.bat", "CurrentDirectory": "D:\\Jobs\\Export\\", "Computer": "app01.contoso.com"},
  {"_expect": true, "_note": "An image mounted at D on a workstation runs its payload", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe x.dll,Start", "CurrentDirectory": "D:\\", "Computer": "ws042.contoso.com"}
]
```
```yaml filter focus="8-10"
title: Contoso application server batch jobs
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6e2b9c41-7d8a-4f35-b1c6-3a9e0f2d5b78 # LOLBin started from a mounted image
  selection:
    Computer|startswith: 'app'
    CurrentDirectory|startswith: 'D:\Jobs\'
  condition: not selection
```

If your SIEM tags assets by role, filter on that tag instead of a host name prefix, which is fragile.

The rule has no Defender XDR target because `DeviceProcessEvents` does not record the working directory, and the Kusto backend refuses `CurrentDirectory`. On Defender, the image-open rule below is the closest substitute.

## Red team variations

An attacker who knows about the working-directory rule changes the shortcut so the payload starts outside the image. The table lists the common moves and what still sees them.

| Variation | Effect on the rule | What still catches it |
| --- | --- | --- |
| Set the shortcut's "Start in" to `C:\Windows\System32` and loop over drive letters with `for %d in (D E F G H) do if exist %d:\x.dll ...` | `CurrentDirectory` is on `C:` | The mount itself, below, and `rundll32.exe` loading a DLL from a non-system drive |
| Pad the shortcut's arguments with hundreds of spaces so the Properties dialog shows only the target | None, the rule does not read arguments | SigmaHQ's [LNK command-line padding rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_lnk_exec_hidden_cmd.yml) |
| Ship the payload as a signed EXE inside the image, with no LOLBin at all | No match | Any process whose `Image` starts with a mounted drive letter, which is rare enough to hunt weekly |
| Use a ZIP instead of an image | Explorer copies the file it runs from the archive into a `Temp1_<name>.zip` folder under `%TEMP%`, so `CurrentDirectory` is on `C:` | A LOLBin whose working directory contains `\Temp1_`, which is worth a hunt of its own |

Opening an image leaves a trace that does not depend on the shortcut inside, because Explorer writes its own shortcut to the image into the Recent folder. That file write is what SigmaHQ's [ISO or Image Mount Indicator in Recent Files](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_iso_file_recent.yml) catches.

```sigma live focus="6-12"
title: Disk image opened by a user
logsource:
  product: windows
  category: file_event
detection:
  selection:
    TargetFilename|contains: '\Microsoft\Windows\Recent\'
    TargetFilename|endswith:
      - '.iso.lnk'
      - '.img.lnk'
      - '.vhd.lnk'
      - '.vhdx.lnk'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A user opens an ISO attachment saved from Outlook", "Image": "C:\\Windows\\explorer.exe", "TargetFilename": "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\invoice_0412.iso.lnk"},
  {"_expect": true, "_note": "A user opens a VHDX downloaded from a file-sharing link", "Image": "C:\\Windows\\explorer.exe", "TargetFilename": "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\scan.vhdx.lnk"},
  {"_expect": false, "_note": "A user opens a PDF", "Image": "C:\\Windows\\explorer.exe", "TargetFilename": "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\report.pdf.lnk"}
]
```

## Severity and prevention

The mounted-drive rule belongs at high, because a LOLBin started from a removable or virtual drive on a workstation has few innocent explanations. The image-open rule belongs at medium as context for it. If your business doesn't need to mount images, you can remove the Explorer file association for `.iso`, `.img`, `.vhd` and `.vhdx` through Group Policy, which stops the double-click mount and leaves the image-open rule as a check that the policy still applies.

Some images still carry a macro document, because a file inside a mounted image was the classic way around the Mark of the Web. Others carry a document as a decoy next to the shortcut.

- [Office child processes](https://detection.studio/docs/deeper/office-child-processes): What a macro launches.

## Hunting tips

Images rarely arrive as plain attachments, so hunt for browser processes writing `.iso` or `.img` files. Mandiant's write-up of APT29's 2022 phishing describes ROOTSAW, an HTML attachment whose JavaScript decodes an embedded ISO or IMG and writes it to disk. So the process that creates the `.iso` is often your browser, saving into Downloads, a minute after the user opened an `.html` file from Outlook's attachment cache. SigmaHQ's temp-folder ISO rule below watches the Outlook cache and ZIP paths only, so it misses that write.

Shortcut metadata can tie campaigns together, so keep those fields and pivot on them if your mail gateway or sandbox parses them. Mandiant found that APT29's 2022 LNK files shared an icon location, machine ID and MAC address with some from its 2021 campaigns. Mandiant also notes that Explorer hides the `.lnk` extension even with "show file extensions" turned on, so a shortcut with a PDF icon fools users who check extensions.

Collect `Microsoft-Windows-VHDMP-Operational` from workstations to get the time of the mount. The DFIR Report used event 12 in that channel to confirm that a user had mounted the IcedID image behind a [Quantum ransomware case](https://thedfirreport.com/2022/04/25/quantum-ransomware/).

## Testing with Atomic Red Team

The [atomic test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) mounts an ISO and opens the shortcut inside, which runs `cmd.exe /c start rundll32 AllTheThingsx64.dll,#2` from the mounted drive. The mounted-drive rule should alert.

```powershell
$guid = 'c2587b8d-743d-4985-aa50-c83394eaeb68'
Invoke-AtomicTest T1553.005 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1553.005 -TestGuids $guid
Invoke-AtomicTest T1553.005 -TestGuids $guid -Cleanup
```

The image-open rule stays quiet, because the test mounts the image from PowerShell and Explorer writes nothing to the Recent folder. Double-click `AllTheThings.iso` in `C:\AtomicRedTeam\atomics\T1553.005\bin` to test it.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Mount an ISO image and run executable from the ISO](https://detection.studio/labs/replay?test=T1553.005-2), 0:19 video | 4, up to medium |
| [Execute LNK file from ISO](https://detection.studio/labs/replay?test=T1553.005-4) | 2, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [ISO File Created Within Temp Folders](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_iso_file_mount.yml) | SigmaHQ/sigma | An `.iso` saved into Outlook's attachment cache or opened from a ZIP in `%TEMP%` |
| [Suspicious LNK Double Extension File Created](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_susp_lnk_double_extension.yml) | SigmaHQ/sigma | Shortcuts named like `invoice.pdf.lnk` written outside the Recent folders |
| [Hidden Powershell in Link File Pattern](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_embed_exe_lnk.yml) | SigmaHQ/sigma | `cmd.exe` started by Explorer with `powershell` and `.lnk` on its command line |
| [Suspicious Invoke-Item From Mount-DiskImage](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_run_from_mount_diskimage.yml) | SigmaHQ/sigma | A script that mounts an image and opens a file from its drive letter |
| [Suspicious Mount-DiskImage](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_susp_mount_diskimage.yml) | SigmaHQ/sigma | Any `Mount-DiskImage -ImagePath` in script block logs, a broader hunting version |
| [ISO File Write to Suspicious Folder](https://github.com/mbabinski/Sigma-Rules/blob/main/2023_RedCanary_ThreatDetectionReport/technique_motw_bypass_iso_write_susp_folder.yml) | mbabinski/Sigma-Rules | Any `.iso` written to Downloads or AppData, from Red Canary's 2023 report (experimental) |

## References

- [SigmaHQ: LOLBIN Execution From Abnormal Drive](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_lolbin_exec_from_non_c_drive.yml)
- [SigmaHQ: ISO or Image Mount Indicator in Recent Files](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_iso_file_recent.yml)
- [SigmaHQ: ISO Image Mounted](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_iso_mount.yml)
- [SigmaHQ: Suspicious LNK Command-Line Padding with Whitespace Characters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_lnk_exec_hidden_cmd.yml)
- [ATT&CK T1553.005: Mark-of-the-Web Bypass](https://attack.mitre.org/techniques/T1553/005/)
- [ATT&CK T1204.002: Malicious File](https://attack.mitre.org/techniques/T1204/002/)
- [Mandiant: Tracking APT29 phishing campaigns](https://cloud.google.com/blog/topics/threat-intelligence/tracking-apt29-phishing-campaigns/)
- [Microsoft: Breaking down NOBELIUM's latest early-stage toolset](https://www.microsoft.com/en-us/security/blog/2021/05/28/breaking-down-nobeliums-latest-early-stage-toolset/)
- [Microsoft: Raspberry Robin worm and pre-ransomware activity](https://www.microsoft.com/en-us/security/blog/2022/10/27/raspberry-robin-worm-part-of-larger-ecosystem-facilitating-pre-ransomware-activity/)
- [The DFIR Report: Quantum Ransomware](https://thedfirreport.com/2022/04/25/quantum-ransomware/)
- [Red Canary: Mark-of-the-Web Bypass](https://redcanary.com/threat-detection-report/techniques/mark-of-the-web-bypass/)
