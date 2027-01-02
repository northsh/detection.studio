# DLL sideloading

> Catch a trusted executable copied into a user-writable folder that loads an unsigned DLL dropped beside it.

Source: https://detection.studio/docs/deeper/dll-sideloading

> [!TIP] Page summary
> - Turn on Sysmon image load events (event 7) for user-writable folders, as they're off by default.
> - Alert when a process running from `AppData`, `ProgramData`, `Users\Public` or `Windows\Temp` loads an unsigned DLL from one of those folders.
> - Put your per-user installs and in-house tools in a [filter file](https://detection.studio/docs/filtering), keyed on the full path of the process and the DLL folder.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows image loads](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-7-image-loaded) | Sysmon event 7: a process loads a module, such as a DLL, that the configuration includes | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 7, which is off by default, or an EDR sensor |

## Signed hosts and planted DLLs

Your endpoint detection and response (EDR) agent shows a signed vendor program starting. To tell whether it's running someone else's code, check where it loaded its DLLs from. Unless a library is on the KnownDLLs list, Windows looks for it in the executable's own folder before it searches `System32`. The attacker copies a signed program into a folder they can write to, drops a library the program imports next to it, and runs the program.

Search your repository for both `t1574.002` and `t1574.001` to measure [coverage](https://detection.studio/docs/coverage/scoping#choosing-sources-by-technique). If you search only for the current ID, you'll miss older detections that still carry the revoked one. ATT&CK merged DLL Side-Loading (T1574.002) into [T1574.001](https://attack.mitre.org/techniques/T1574/001/), now titled "DLL", which covers sideloading, search order hijacking and phantom DLLs together.

> [!FIELD] Google Threat Intelligence Group, 2025
> UNC6384 sideloaded PlugX through a Canon printer tool. Its MSI held `cnmpaui.exe`, described as the Canon IJ Printer Assistant Tool, and a loader named `cnmpaui.dll` that GTIG tracks as CANONSTAGER. Running the tool loaded CANONSTAGER, which deployed SOGU.SEC, also known as PlugX, in memory. A Run key value named `CanonPrinter` pointed at `%APPDATA%\cnmpaui.exe` to start it again at logon.

A trojanized `ManageEngine-OpManager.msi` sideloaded Bumblebee in a [2025 intrusion](https://thedfirreport.com/2025/08/05/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira/) that ended in Akira ransomware. The DFIR Report describes how it installed the real product and loaded the malware as `msimg32.dll` through `consent.exe`. The people who ran it were IT administrators looking for the tool on Bing.

<Screenshot src="https://detection.studio/images/docs/dll-sideloading/planted-dll.png" alt="File Explorer showing consent.exe and msimg32.dll side by side in a Temp folder under AppData with the same modified time, above the Properties dialogs of both files" caption="A copy of consent.exe (1) sits in a Temp folder beside msimg32.dll (2), and both were written in the same minute. The program carries a valid Microsoft Windows signature, while the DLL has no Digital Signatures tab at all (3), which is the pairing the fixed rule below looks for." />

## Common rule failures

Many published rules start from a list of DLL names that attackers have abused, and alert when one loads from outside `System32`. The example below uses four well-known names.

```sigma live exercise focus="6-16"
title: Sideloaded system DLL by name
logsource:
  product: windows
  category: image_load
detection:
  selection:
    ImageLoaded|endswith:
      - '\msimg32.dll'
      - '\version.dll'
      - '\WindowsCodecs.dll'
      - '\dbghelp.dll'
  filter_system:
    ImageLoaded|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Windows\SysWOW64\'
      - 'C:\Windows\WinSxS\'
  condition: selection and not filter_system
level: high
```
```json events
[
  {"_expect": true, "_note": "A staged consent.exe loads msimg32.dll from its own temp folder", "EventID": 7, "Image": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\opm\\consent.exe", "ImageLoaded": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\opm\\msimg32.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "Explorer loads the real msimg32.dll", "EventID": 7, "Image": "C:\\Windows\\explorer.exe", "ImageLoaded": "C:\\Windows\\System32\\msimg32.dll", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The Canon tool in AppData loads the CANONSTAGER loader", "EventID": 7, "Image": "C:\\Users\\jdoe\\AppData\\Roaming\\cnmpaui.exe", "ImageLoaded": "C:\\Users\\jdoe\\AppData\\Roaming\\cnmpaui.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "A vendor viewer loads the signed copy of version.dll it ships with", "EventID": 7, "Image": "C:\\Program Files\\Contoso\\Viewer\\viewer.exe", "ImageLoaded": "C:\\Program Files\\Contoso\\Viewer\\version.dll", "Signed": "true", "Signature": "Contoso Ltd", "SignatureStatus": "Valid"}
]
```

A list of Windows DLL names misses the PlugX loader. `cnmpaui.dll` belongs to a Canon tool. The rule also pages you for the Contoso viewer and the `version.dll` it ships. Before reading on, try to catch the Canon loader without adding its name, and keep the viewer quiet without naming it.

## How to fix it

> [!SUCCESS]- Show the answer
> Stop keying on the DLL name and key on where the two files sit. A legitimate install puts the program and its DLLs in `Program Files` or `System32`, which a standard user can't write to. A sideload needs a folder the attacker can write to, and their DLL is rarely signed. The fixed version asks for a process in a user-writable folder that loads an unsigned DLL from one.

```sigma live focus="7-21"
title: Unsigned DLL loaded by a process in a user-writable folder
id: 8d2f4c1a-6b3e-4f7a-9c5d-2e1b0a7f6c93
logsource:
  product: windows
  category: image_load
detection:
  selection_process:
    Image|contains:
      - '\AppData\'
      - '\ProgramData\'
      - '\Users\Public\'
      - '\Windows\Temp\'
      - '\PerfLogs\'
  selection_dll:
    ImageLoaded|contains:
      - '\AppData\'
      - '\ProgramData\'
      - '\Users\Public\'
      - '\Windows\Temp\'
      - '\PerfLogs\'
    Signed: 'false'
  condition: all of selection_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "A staged consent.exe loads msimg32.dll from its own temp folder", "EventID": 7, "Image": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\opm\\consent.exe", "ImageLoaded": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\opm\\msimg32.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "Explorer loads the real msimg32.dll", "EventID": 7, "Image": "C:\\Windows\\explorer.exe", "ImageLoaded": "C:\\Windows\\System32\\msimg32.dll", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The Canon tool in AppData loads the CANONSTAGER loader", "EventID": 7, "Image": "C:\\Users\\jdoe\\AppData\\Roaming\\cnmpaui.exe", "ImageLoaded": "C:\\Users\\jdoe\\AppData\\Roaming\\cnmpaui.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "A vendor viewer loads the signed copy of version.dll it ships with", "EventID": 7, "Image": "C:\\Program Files\\Contoso\\Viewer\\viewer.exe", "ImageLoaded": "C:\\Program Files\\Contoso\\Viewer\\version.dll", "Signed": "true", "Signature": "Contoso Ltd", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "A per-user Python install loads an unsigned extension module", "EventID": 7, "Image": "C:\\Users\\jdoe\\AppData\\Local\\Programs\\Python\\Python312\\python.exe", "ImageLoaded": "C:\\Users\\jdoe\\AppData\\Local\\Programs\\Python\\Python312\\Lib\\site-packages\\yaml\\_yaml.cp312-win_amd64.pyd", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "The in-house inventory agent, built with PyInstaller, unpacks to Windows\\Temp as SYSTEM", "EventID": 7, "Image": "C:\\ProgramData\\Contoso\\Inventory\\inventory.exe", "ImageLoaded": "C:\\Windows\\Temp\\_MEI41822\\python312.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": true, "_note": "An attacker drops python.exe into Users\\Public beside their own DLL", "EventID": 7, "Image": "C:\\Users\\Public\\Libraries\\python.exe", "ImageLoaded": "C:\\Users\\Public\\Libraries\\python312.dll", "Signed": "false", "SignatureStatus": "Unavailable"}
]
```
```yaml filter focus="8-14"
title: Per-user and in-house software that loads unsigned DLLs
logsource:
  product: windows
  category: image_load
filter:
  rules:
    - 8d2f4c1a-6b3e-4f7a-9c5d-2e1b0a7f6c93 # Unsigned DLL loaded by a process in a user-writable folder
  python_user_install:
    Image|endswith: '\AppData\Local\Programs\Python\Python312\python.exe'
    ImageLoaded|contains: '\AppData\Local\Programs\Python\Python312\Lib\site-packages\'
  contoso_inventory:
    Image: 'C:\ProgramData\Contoso\Inventory\inventory.exe'
    ImageLoaded|startswith: 'C:\Windows\Temp\_MEI'
  condition: not (python_user_install or contoso_inventory)
```

Python extension modules (`.pyd`) and PyInstaller bundles are noisy sources. They load unsigned DLLs from user-writable folders as part of normal use. Each exclusion pins the process path and the DLL's directory together, so the attacker's `python.exe` in `Users\Public` still alerts. SigmaHQ's [Potential Python DLL SideLoading](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_python.yml) carries the same PyInstaller `_MEI` exclusion. You can borrow its list.

Keep a name-based rule running beside this one. A payload with a stolen or purchased certificate doesn't match `Signed: 'false'`. SigmaHQ's [Potential System DLL Sideloading From Non System Locations](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_from_non_system_location.yml) is a good one.

The process selection keeps search order hijacking out of this rule. That case needs a different response. Without it, an application in `Program Files` that picks up an unsigned DLL from `AppData` through a writable `PATH` entry would alert too. The vulnerable program there is installed properly, and the fix is the `PATH` entry or the vendor's patch. Give hijacking its own rule so each alert tells the responder the case they're in.

After an alert, pull the file creation events (Sysmon event 11) for both files. A sideload usually shows the executable and the DLL written into the same directory within seconds of each other, by an installer, an archiver or a script, and that parent process is where your timeline starts.

## Hunting tips

- Scope Sysmon's `ImageLoad` to the user-writable folders above. Microsoft's Sysmon page warns that logging every image load "will generate a significant amount of logging", and a scoped include list keeps the volume tied to the folders this rule reads.
- Defender for Endpoint's `DeviceImageLoadEvents` has no signature column, and the `microsoft_xdr` pipeline rejects `Signed` when it converts the fixed rule. Join to `DeviceFileCertificateInfo` on `SHA1` to get `IsSigned`, with `kind=leftouter` so loads of files Defender didn't record stay in the result.
- [HijackLibs](https://github.com/wietze/HijackLibs) records each sideloadable DLL with its `ExpectedLocations` and the vulnerable executables. Its `msimg32.dll` entry lists `consent.exe` and a PDF reader that ships its own copy in `Program Files`, which is the false positive a name list runs into. Generate your name lists and their folder exclusions from it.
- Hunt the host binary in process creation too. A Windows binary such as `consent.exe` or `wab.exe` has one or two home folders, so a copy running anywhere else should be investigated.
- Stack process hashes by folder. A signed vendor executable whose `SHA256` your fleet only ever sees in `Program Files` and that turns up once in `AppData\Roaming` is a lead even when the DLL rules stay quiet.
- Check persistence that points into the same folder. The UNC6384 Run key started `%APPDATA%\cnmpaui.exe`, and a [Run key](https://detection.studio/docs/deeper/run-keys) rule that flags values under `AppData` would have caught the second launch.

- [Renamed binaries](https://detection.studio/docs/deeper/renamed): Catch a system tool by its original file name.
- [Fake system processes](https://detection.studio/docs/deeper/masquerading): System process names running from the wrong path.

## Prevention and testing

Install software for the whole machine, in `Program Files`, where a standard user can't drop a DLL next to it. Application control closes the rest if it checks libraries as well as programs. In AppLocker that's the DLL rule collection. It is off until you enable it.

Copy Atomic Red Team's sideload files to a user-writable folder yourself, as the packaged test runs from `C:\AtomicRedTeam`, outside the rule's folders, and downloads only the EXE. The test starts Notepad++'s signed updater, `GUP.exe`, next to an unsigned `libcurl.dll` that opens the calculator.

```powershell
$src = 'C:\AtomicRedTeam\atomics\T1574.001\bin'
$dst = "$env:PUBLIC\gup"
New-Item $dst -ItemType Directory -Force | Out-Null
Copy-Item "$src\GUP.exe", "$src\libcurl.dll" $dst
Start-Process "$dst\GUP.exe"
```

The rule should alert on `libcurl.dll` with `Signed` set to `false`. Close the calculator and delete the folder when you're done.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [DLL Side-Loading using the Notepad++ GUP.exe binary](https://detection.studio/labs/replay?test=T1574.001-4) | 1, up to high |
| [DLL Search Order Hijacking - amsi.dll](https://detection.studio/labs/replay?test=T1574.001-1), 0:11 video | 9, up to high |
| [DLL Search Order Hijacking,DLL Sideloading Of KeyScramblerIE.DLL Via KeyScrambler.EXE](https://detection.studio/labs/replay?test=T1574.001-6), 0:15 video | 5, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Potential System DLL Sideloading From Non System Locations](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_from_non_system_location.yml) | SigmaHQ/sigma | Several hundred Windows DLL names loaded from outside the system folders, with maintained vendor exclusions |
| [Abusable DLL Potential Sideloading From Suspicious Location](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_abused_dlls_susp_paths.yml) | SigmaHQ/sigma | Third-party DLLs such as `libcef.dll` and `coreclr.dll` loaded from `Users\Public`, `Windows\Temp` and profile folders |
| [Potential DLL Sideloading Of Non-Existent DLLs From System Folders](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_non_existent_dlls.yml) | SigmaHQ/sigma | Phantom DLLs in `System32` without a valid Microsoft signature |
| [Potential PlugX Activity](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2017/Malware/PlugX/proc_creation_win_malware_plugx_susp_exe_locations.yml) | SigmaHQ/sigma | Process creation of twelve host binaries PlugX has used, outside their install folders |
| [Potential Python DLL SideLoading](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_python.yml) | SigmaHQ/sigma | `python3*.dll` loaded outside standard installs, with PyInstaller and Anaconda exclusions |
| [consent.exe Executing From Non-Standard Path](https://github.com/dcrowder252/threat-hunting-detections/blob/main/intel-hunts/bumblebee-adaptixc2-akira/intel_windows_binary_non_standard_path.yml) | dcrowder252/threat-hunting-detections | Experimental, the Bumblebee host binary outside `System32`, with a second rule in the file for `wab.exe` |
| [Shrpubw Execution from Unexpected File Path](https://github.com/mbabinski/Sigma-Rules/blob/main/2022_RedCanary_ThreatDetectionReport/shrpubw_execution_from_unexpected_path.yml) | mbabinski/Sigma-Rules | Experimental, `shrpubw.exe` running outside `System32` |

## References

- [Google Threat Intelligence Group: PRC-nexus espionage campaign hijacks web traffic to target diplomats](https://cloud.google.com/blog/topics/threat-intelligence/prc-nexus-espionage-targets-diplomats)
- [The DFIR Report: From Bing Search to Ransomware, Bumblebee and AdaptixC2 Deliver Akira](https://thedfirreport.com/2025/08/05/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira/)
- [Wietze Beukema: HijackLibs](https://github.com/wietze/HijackLibs)
- [Microsoft: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft: DeviceFileCertificateInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [ATT&CK T1574.001: DLL](https://attack.mitre.org/techniques/T1574/001/)
- [Elastic Security Labs: Hunting for Suspicious Windows Libraries for Execution and Defense Evasion](https://www.elastic.co/security-labs/blog/Hunting-for-Suspicious-Windows-Libraries-for-Execution-and-Evasion)
