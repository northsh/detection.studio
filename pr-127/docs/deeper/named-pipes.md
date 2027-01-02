# C2 named pipes

> Catch the named pipes that command and control frameworks create, including the renamed ones an operator's profile hides behind browser pipe names.

Source: https://detection.studio/docs/deeper/named-pipes

Before you rely on a rule for named pipes, check which pipe names your Sysmon configuration lets you see. A pipe that changes name can disappear from the logs before your rule gets a chance to inspect it.

> [!TIP] Page summary
> - Collect Sysmon events 17 and 18 for every pipe, then alert on the default Cobalt Strike pipe names at critical severity.
> - Alert on Chromium-style `\mojo.` pipes created by anything other than a browser or Electron app, and on Windows service pipe names with a hex suffix.
> - Exclude Electron apps by their full install path under `Program Files` in a [filter file](https://detection.studio/docs/filtering).

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows named pipes](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-17-pipeevent-pipe-created) | Sysmon event 17 when a process creates a named pipe, and event 18 when a client connects to one | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) events 17 and 18 |

## Pipes in post-exploitation

Most command and control (C2) frameworks talk over named pipes in two places. An SMB beacon on a host with no internet access relays its traffic through a pipe to a beacon that has it, and the "fork and run" jobs such as `mimikatz` or `screenshot` start a sacrificial process that sends its output back to the beacon through a pipe. Cobalt Strike ships with default names for both, and those names are in the SwiftOnSecurity Sysmon configuration and SigmaHQ's [CobaltStrike Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike.yml) rule.

| Use | Default name | Created by |
| --- | --- | --- |
| Default Artifact Kit payload | `\MSSE-1234-server` | The beacon process |
| SMB beacon listener | `\msagent_4f` | The beacon process |
| Fork-and-run job output | `\postex_a1b2` | The sacrificial process, often `rundll32.exe` |
| SMB payload staging, as in `jump psexec_psh` | `\status_4f` | The stager on the target |

The SwiftOnSecurity configuration records only names on its list of known threats. That leaves out the renamed pipes in the next example.

Check for Sysmon event 17 when a process creates a pipe and event 18 when a client connects. Both include the pipe name and the process `Image`. Collect all pipe events and filter them in your SIEM.

## Common rule failures

The first rule to try matches Cobalt Strike's default pipe names. Watch the two renamed pipes in the events.

```sigma live exercise focus="6-14"
title: Cobalt Strike named pipe
logsource:
  product: windows
  category: pipe_created
detection:
  selection_msse:
    PipeName|contains|all:
      - '\MSSE-'
      - '-server'
  selection_prefix:
    PipeName|startswith:
      - '\msagent_'
      - '\postex_'
      - '\status_'
  condition: 1 of selection_*
level: critical
```
```json events
[
  {"_expect": true, "_note": "A default SMB beacon opens its listener pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\msagent_4f", "Image": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": true, "_note": "A fork-and-run job returns output through the default post-exploitation pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\postex_8a2c", "Image": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": true, "_note": "A malleable profile renames the SMB pipe to look like Chrome's IPC pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.5688.8052.183894939787088877e1", "Image": "C:\\Windows\\System32\\dllhost.exe"},
  {"_expect": true, "_note": "A malleable profile names the post-exploitation pipe after the workstation service", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\wkssvc_5d", "Image": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": false, "_note": "Chrome opens one of its own IPC pipes", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.14528.10340.6431977716459718294", "Image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"},
  {"_expect": false, "_note": "The print spooler creates its own pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\spoolss", "Image": "C:\\Windows\\System32\\spoolsv.exe"}
]
```

Both renamed pipes get through. A careful operator changes the default names before an engagement. `msagent_`, `status_` and `postex_` are the defaults of the profile settings `pipename`, `pipename_stager` and `post-ex.pipename`. Before reading on, try to catch the `mojo` pipe without matching Chrome, and the `wkssvc_5d` pipe without matching the real service.

## How to fix it

> [!SUCCESS]- Show the answer
> A renamed pipe still has to be created by some process. The operator cannot hide that as easily. Chromium names its IPC pipes `\mojo.<pid>.<tid>.<random>`, so a mojo pipe from `dllhost.exe` or `rundll32.exe` points to a beacon copying them. The real Windows service pipes such as `\wkssvc`, `\ntsvcs` and `\spoolss` have no suffix at all, so the same names with two hex digits on the end are lookalikes, which is the idea behind SigmaHQ's [CobaltStrike Named Pipe Pattern Regex](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike_re.yml).
>
> The filter covers two Contoso apps that create mojo pipes all day, Visual Studio Code and the new Microsoft Teams. VS Code is an Electron app built on Chromium, and Teams renders through Edge WebView2. Most of the Teams pipes come from `msedgewebview2.exe`, which the rule already treats as a browser, so the filter only has to cover `ms-teams.exe` itself. Teams installs as an MSIX package into a versioned folder such as `MSTeams_25153.1010.3727.5483_x64__8wekyb3d8bbwe`, so the filter matches the folder's prefix under `WindowsApps`, which standard users can't write to. VS Code is excluded by its full machine-wide path. Per-user installs in `AppData` stay in scope. Any user can write there, and pushing those apps to a machine-wide install is the better fix than excluding a writable path.

```sigma live focus="16-30"
title: Cobalt Strike named pipe
id: 8b3d6f21-4c7e-4a9d-b2e5-1f0a9c8d7e64
logsource:
  product: windows
  category: pipe_created
detection:
  selection_msse:
    PipeName|contains|all:
      - '\MSSE-'
      - '-server'
  selection_prefix:
    PipeName|startswith:
      - '\msagent_'
      - '\postex_'
      - '\status_'
  selection_lookalike:
    PipeName|re: '^\\(wkssvc|ntsvcs|scerpc|spoolss|srvsvc|lsarpc|samr|netlogon)_?[0-9a-f]{2,4}$'
  mojo:
    PipeName|startswith: '\mojo.'
  browser:
    Image|endswith:
      - '\chrome.exe'
      - '\msedge.exe'
      - '\msedgewebview2.exe'
      - '\brave.exe'
      - '\opera.exe'
  condition: 1 of selection_* or (mojo and not browser)
level: critical
```
```json events
[
  {"_expect": true, "_note": "A default SMB beacon opens its listener pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\msagent_4f", "Image": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": true, "_note": "A fork-and-run job returns output through the default post-exploitation pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\postex_8a2c", "Image": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": true, "_note": "A malleable profile renames the SMB pipe to look like Chrome's IPC pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.5688.8052.183894939787088877e1", "Image": "C:\\Windows\\System32\\dllhost.exe"},
  {"_expect": true, "_note": "A malleable profile names the post-exploitation pipe after the workstation service", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\wkssvc_5d", "Image": "C:\\Windows\\System32\\rundll32.exe"},
  {"_expect": false, "_note": "Chrome opens one of its own IPC pipes", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.14528.10340.6431977716459718294", "Image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"},
  {"_expect": false, "_note": "The print spooler creates its own pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\spoolss", "Image": "C:\\Windows\\System32\\spoolsv.exe"},
  {"_expect": false, "_note": "Visual Studio Code, installed machine-wide, opens a mojo pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.9120.4412.2385507104223711530", "Image": "C:\\Program Files\\Microsoft VS Code\\Code.exe"},
  {"_expect": false, "_note": "New Teams, installed from its MSIX package, opens a mojo pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.7344.2210.1187729900143265551", "Image": "C:\\Program Files\\WindowsApps\\MSTeams_25153.1010.3727.5483_x64__8wekyb3d8bbwe\\ms-teams.exe"},
  {"_expect": true, "_note": "A beacon copied into a user profile and named Code.exe opens a mojo pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\mojo.5688.8052.35780273329370473a0", "Image": "C:\\Users\\alice\\AppData\\Local\\Temp\\Code.exe"}
]
```
```yaml filter focus="8-13"
title: Contoso Electron and WebView2 apps create mojo pipes
logsource:
  product: windows
  category: pipe_created
filter:
  rules:
    - 8b3d6f21-4c7e-4a9d-b2e5-1f0a9c8d7e64 # Cobalt Strike named pipe
  selection_mojo:
    PipeName|startswith: '\mojo.'
  selection_image:
    - Image: 'C:\Program Files\Microsoft VS Code\Code.exe'
    - Image|startswith: 'C:\Program Files\WindowsApps\MSTeams_'
  condition: not all of selection_*
```

A beacon named `chrome.exe` in `Temp` would pass the mojo check. The rule matches browsers on `endswith` to cover their several install paths. If that worries you, move the browsers into the filter file with full paths too, at the cost of a longer list to maintain.

## Red team variations

| Variation | Effect | What still catches it |
| --- | --- | --- |
| Rename both pipes in the malleable profile | Default-name selections miss | The mojo and lookalike selections, if the new names copy Chrome or a Windows service |
| Pick a random, unique name such as `\Contoso_SyncSvc` | Every name-based selection misses | A [baseline](https://detection.studio/docs/baselining#baselining-a-behaviour-rule) of which `Image` creates which pipe prefix, and a pipe from `rundll32.exe` with no command line |
| Use a TCP beacon for peer-to-peer | No SMB listener pipe | Network connections between workstations on an unusual port |
| Run post-exploitation as a beacon object file (BOF) | No fork and run, so no job pipe | The behaviour of the job itself, such as [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) or [DCSync](https://detection.studio/docs/deeper/dcsync) |

Against the random name in the second row, the signal left is a process creating pipes when it normally creates none. After your first week of collecting events 17 and 18, list the pipe-creating images per host group and alert on new ones.

## Severity

The default names stay at critical, the level SigmaHQ gives them with no known false positives. The mojo and lookalike selections can share that level once the Electron and WebView2 filter is in place, though if you cannot install apps machine-wide they will need a week of tuning at high first.

## Hunting tips

An operator who starts from a public malleable profile inherits its pipe names. Those names belong in a rule. The [threatexpress profile walkthrough](https://github.com/threatexpress/malleable-c2/blob/master/MalleableExplained.md) sets the post-exploitation pipe to `Winsock2\CatalogChangeListener-###-0,`, a copy of a real Windows pipe name with a trailing comma. SigmaHQ's [CobaltStrike Named Pipe Patterns](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml) rule keys on that `-0,` ending, which the pipes Windows creates don't have. Grep the public profile collections for other names that differ from a real pipe by one character and add each as a selection.

Unmanaged PowerShell inside a sacrificial `rundll32.exe` shows up as a `\PSHost` pipe, which the PowerShell runtime creates in whichever process hosts it. SigmaHQ's [Alternate PowerShell Hosts Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_powershell_alternate_host_pipe.yml) alerts when that process isn't `powershell.exe`, `pwsh.exe` or one of a short list of Microsoft hosts. A State Farm red team write-up reports that the pipe name also carries the host's process ID and name, so you can tie the pipe back to its process from the name alone.

## Testing with Atomic Red Team

[Atomic Red Team](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) ships a small program that creates pipes with Cobalt Strike's default names, so you can test without a beacon. The test below creates the `postex_` pipe used from version 4.2, and the fixed rule should alert. No alert usually means Sysmon isn't configured to log pipe creation.

```powershell
$guid = '7a48f482-246f-4aeb-9837-21c271ebf244'
Invoke-AtomicTest T1559 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1559 -TestGuids $guid
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Cobalt Strike Artifact Kit pipe](https://detection.studio/labs/replay?test=T1559-1) | 1, up to critical |
| [Cobalt Strike Lateral Movement (psexec_psh) pipe](https://detection.studio/labs/replay?test=T1559-2) | 1, up to critical |
| [Cobalt Strike post-exploitation pipe (4.2 and later)](https://detection.studio/labs/replay?test=T1559-4) | 1, up to critical |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Alternate PowerShell Hosts Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_powershell_alternate_host_pipe.yml) | SigmaHQ/sigma | A `\PSHost` pipe from a process that isn't a known PowerShell host |
| [Malicious Named Pipe Created](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_susp_malicious_namedpipes.yml) | SigmaHQ/sigma | Pipe names from known malware families and APT tooling |
| [HackTool - Credential Dumping Tools Named Pipe Created](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_generic_cred_dump_tools_pipes.yml) | SigmaHQ/sigma | `\lsadump`, `\cachedump` and `\wceservicepipe` from credential dumpers |
| [PUA - PAExec Default Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_pua_paexec_default_pipe.yml) | SigmaHQ/sigma | The PsExec clone's `\PAExec` pipe, used for lateral movement over SMB |
| [Suspicious Impacket Pipe Creation - Psexec](https://github.com/mbabinski/Sigma-Rules/blob/main/2023_Impacket/psexec/win_pipe_created_remcom_impacket_psexec.yml) | mbabinski/Sigma-Rules | A `\RemCom_` pipe from an eight-letter binary in `C:\Windows`, experimental |
| [Cobalt Strike Beacon Implant Command Issued via Named Pipe](https://github.com/mbabinski/Sigma-Rules/blob/main/2023_RedCanary_ThreatDetectionReport/threat_cobalt_strike_beacon_implant.yml) | mbabinski/Sigma-Rules | Red Canary's prefix list, including `\lsarpc_` and `\samr_` lookalikes, experimental and set to low |

## References

- [SigmaHQ: CobaltStrike Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike.yml)
- [SigmaHQ: CobaltStrike Named Pipe Pattern Regex](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike_re.yml)
- [SigmaHQ: CobaltStrike Named Pipe Patterns](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml)
- [Guide to Named Pipes and Hunting for Cobalt Strike Pipes](https://svch0st.medium.com/guide-to-named-pipes-and-hunting-for-cobalt-strike-pipes-dc46b2c5f575)
- [ATT&CK T1559: Inter-Process Communication](https://attack.mitre.org/techniques/T1559/)
- [WithSecure: Detecting Cobalt Strike default modules via named pipe analysis](https://labs.withsecure.com/blog/detecting-cobalt-strike-default-modules-via-named-pipe-analysis)
- [State Farm: Red Team Research, Runspace Debugging](https://engineering.statefarm.com/blog/red-team-research-runspace-debugging)
- [threatexpress: Malleable C2 profile explained](https://github.com/threatexpress/malleable-c2/blob/master/MalleableExplained.md)
