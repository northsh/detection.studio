# Remote service creation

> Catch PsExec-style lateral movement from the System log event 7045 on the target host.

Source: https://detection.studio/docs/deeper/remote-services

> [!TIP] Do this
> 1. Collect the System log and alert on event 7045 whose `ImagePath` runs a shell, sits in `C:\Windows` outside `System32`, or names `PSEXESVC`.
> 2. Exclude your deployment tool by service name and install folder together in a [filter file](https://detection.studio/docs/filtering).

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [System 7045](https://detection.studio/docs/sources/windows-channels#system-7045-service-installs) | The Service Control Manager installs a new service or driver service, before anything starts it | Written by default |

## Events on the target

PsExec, Impacket and Cobalt Strike look different from the operator's chair, but they all do the same thing on the target. They copy a payload over the `ADMIN$` share, or put a command line straight into the service definition, and then ask the Service Control Manager to create and start the service. That request is what you detect, because the Service Control Manager writes event 7045 to the target's System log, with `Provider_Name` `Service Control Manager`, whichever tool made it. [T1569.002](https://attack.mitre.org/techniques/T1569/002/) and [T1021.002](https://attack.mitre.org/techniques/T1021/002/) cover the pair.

| Tool | `ServiceName` | `ImagePath` |
| --- | --- | --- |
| Sysinternals PsExec | `PSEXESVC` | `%SystemRoot%\PSEXESVC.exe` |
| Impacket `psexec.py` | 4 random letters | `%systemroot%\<8 random letters>.exe` |
| Impacket `smbexec.py` | 8 random letters | `%COMSPEC% /Q /c echo <cmd> ^> \\%COMPUTERNAME%\C$\__output_<random> ...` |
| Cobalt Strike service payload | random | `\\127.0.0.1\ADMIN$\<random>.exe` |
| Cobalt Strike `getsystem` | random | `%COMSPEC% /c echo <hex> > \\.\pipe\<name>` |

The `%COMSPEC%` and `\\127.0.0.1\ADMIN$\` forms come from SigmaHQ's [Meterpreter or Cobalt Strike getsystem rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_meterpreter_or_cobaltstrike_getsystem_service_installation.yml) and the [Impacket lateral movement rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_impacket_lateral_movement.yml). Apart from `PSEXESVC`, these service names are random, so the rule has to look at the image path instead, which keeps the same shape from run to run.

## Common rule failures

This rule looks for PsExec by name plus a shell in the image path.

```sigma live exercise focus="6-14"
title: Remote service runs a shell
logsource:
  product: windows
  service: system
detection:
  selection_eid:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
  selection_tool:
    - ServiceName: 'PSEXESVC'
    - ImagePath|contains:
        - 'cmd.exe /c'
        - 'powershell'
  condition: selection_eid and selection_tool
level: high
```
```json events
[
  {"_expect": true, "_note": "An administrator runs Sysinternals PsExec against a server", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket smbexec, which puts the command in the service", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "pLwKcVxe", "ImagePath": "%COMSPEC% /Q /c echo whoami ^> \\\\%COMPUTERNAME%\\C$\\__output_RtYbNmQa 2^>^&1 > %SYSTEMROOT%\\hGfDsAzx.bat & %COMSPEC% /Q /c %SYSTEMROOT%\\hGfDsAzx.bat & del %SYSTEMROOT%\\hGfDsAzx.bat", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket psexec, which uploads a randomly named binary to ADMIN$", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "kQzr", "ImagePath": "%systemroot%\\XbTgQhLe.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker installs a Cobalt Strike service payload that runs from the loopback ADMIN$ share", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "a1b2c3d", "ImagePath": "\\\\127.0.0.1\\ADMIN$\\a1b2c3d.exe", "AccountName": "LocalSystem"},
  {"_expect": false, "_note": "Windows Update installs a kernel driver", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "vmci", "ImagePath": "\\SystemRoot\\System32\\drivers\\vmci.sys", "AccountName": ""}
]
```

Only PsExec and the driver behave as expected, and every other tool in the table gets through. Before reading on, try to catch the three misses without matching the driver.

## Matching the image path

> [!SUCCESS]- Show the answer
> Two selections cover the five rows of the table. `selection_shell` adds `%COMSPEC%`, the variable Impacket and Cobalt Strike write in place of `cmd.exe`. `selection_windir` catches any service binary dropped into the Windows folder over `ADMIN$`, which covers PsExec and Impacket without naming either. `filter_main_os` removes the drivers and system services that legitimately live in `System32`.

```sigma live focus="10-25"
title: Remote service runs a shell or an ADMIN$ binary
id: 6d2e8f14-3b7a-4c59-a0e1-9f4c2b7d8e36
logsource:
  product: windows
  service: system
detection:
  selection_eid:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
  selection_shell:
    ImagePath|contains:
      - '%COMSPEC%'
      - 'cmd.exe'
      - 'cmd /'
      - 'powershell'
      - 'pwsh'
  selection_windir:
    ImagePath|contains:
      - '%SystemRoot%\'
      - ':\Windows\'
      - '\ADMIN$\'
  filter_main_os:
    ImagePath|contains:
      - '\System32\'
      - '\SysWOW64\'
  condition: selection_eid and (selection_shell or (selection_windir and not filter_main_os))
level: high
```
```json events
[
  {"_expect": true, "_note": "An administrator runs Sysinternals PsExec against a server", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket smbexec, which puts the command in the service", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "pLwKcVxe", "ImagePath": "%COMSPEC% /Q /c echo whoami ^> \\\\%COMPUTERNAME%\\C$\\__output_RtYbNmQa 2^>^&1 > %SYSTEMROOT%\\hGfDsAzx.bat & %COMSPEC% /Q /c %SYSTEMROOT%\\hGfDsAzx.bat & del %SYSTEMROOT%\\hGfDsAzx.bat", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket psexec, which uploads a randomly named binary to ADMIN$", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "kQzr", "ImagePath": "%systemroot%\\XbTgQhLe.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker installs a Cobalt Strike service payload that runs from the loopback ADMIN$ share", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "a1b2c3d", "ImagePath": "\\\\127.0.0.1\\ADMIN$\\a1b2c3d.exe", "AccountName": "LocalSystem"},
  {"_expect": false, "_note": "Windows Update installs a kernel driver", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "vmci", "ImagePath": "\\SystemRoot\\System32\\drivers\\vmci.sys", "AccountName": ""},
  {"_expect": false, "_note": "PDQ Deploy installs its runner service to push a package", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PDQDeployRunner-1", "ImagePath": "C:\\Windows\\AdminArsenal\\PDQDeployRunner\\service-1\\PDQDeployRunner-1.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker names a payload service after the PDQ runner to blend in", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PDQDeployRunner-1", "ImagePath": "%systemroot%\\PDQDeployRunner-1.exe", "AccountName": "LocalSystem"}
]
```
```yaml filter focus="8-11"
title: PDQ Deploy runner services
logsource:
  product: windows
  service: system
filter:
  rules:
    - 6d2e8f14-3b7a-4c59-a0e1-9f4c2b7d8e36 # Remote service runs a shell or an ADMIN$ binary
  selection:
    ServiceName|startswith: 'PDQDeployRunner-'
    ImagePath|startswith: 'C:\Windows\AdminArsenal\PDQDeployRunner\'
  condition: not selection
```

Your deployment tooling will trip this rule, because tools like [PDQ Deploy](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_pdqdeploy_runner.yml) use the same mechanism as PsExec and install a `PDQDeployRunner-<n>` service on each target. The filter allows it only when both the name and the install folder match, so the last event, an attacker who copied the name into the Windows root, still alerts.

## Severity and deployment

Keep PsExec off the allowlist. An administrator using it from a jump host is quick to triage, and an attacker's `PSEXESVC` looks the same in event 7045. Allowlist your deployment tools by folder instead, one filter file each, so a reviewer can see every exception in one directory.

`selection_windir` also fires on a legitimate installer that drops into `C:\Windows`, so check the first week of results and add filters before you page on it. SigmaHQ splits the same idea across [suspicious service paths](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_susp.yml), [script in a service](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_script.yml) and [PsExec](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_sysinternals_psexec.yml). The single rule above keeps the tuning in one place. For the WMI route to the same result, see [WMI remote execution](https://detection.studio/docs/deeper/wmi-execution).

PsExec-style tools talk to the new service over a named pipe, and Cobalt Strike's default pipe names are a cheaper signal on the same intrusion, as [named pipes](https://detection.studio/docs/deeper/named-pipes) shows. Impacket and Cobalt Strike can also authenticate with a stolen NTLM hash, which [pass-the-hash](https://detection.studio/docs/deeper/pass-the-hash) catches on the target's logon events.

## Hunting tips

Count 7045 events per host when you see `smbexec.py`. Its source creates a service, starts it and deletes it again for every command the operator types, so one interactive session writes a burst of 7045 events on the target, each with a new image path and a `del %SYSTEMROOT%\<8 letters>.bat` at the end. A single 7045 with that shape should alert, and ten in a minute tell you someone is typing.

Event 7045 doesn't record where the request came from. If you audit detailed file share access, event 5145 on `\\*\ADMIN$` carries the source `IpAddress` and the file written, which gives you the operator's host for the timeline. mdecrevoisier's rules below key on `PSEXESVC` and on shells written to `ADMIN$`.

You can also turn on the Defender attack surface reduction rule "Block process creations originating from PSExec and WMI commands" (GUID `d1e49aac-8f56-4280-b9ba-993a6d77406c`) where your admins don't use PsExec. Its block event 1121 names `psexesvc.exe`, and SigmaHQ alerts on it at high.

## Testing with Atomic Red Team

This [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) creates a service named `ARTService` that starts PowerShell through `%COMSPEC%`, runs it and deletes it. The fixed rule should alert on the service installation, event 7045. It runs locally, so it proves the rule and not your network path.

```powershell
$guid = '2382dee2-a75f-49aa-9378-f52df6ed3fb1'
Invoke-AtomicTest T1569.002 -TestGuids $guid
Invoke-AtomicTest T1569.002 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Execute a Command as a Service](https://detection.studio/labs/replay?test=T1569.002-1) | 11, up to high |
| [Use PsExec to execute a command on a remote host](https://detection.studio/labs/replay?test=T1569.002-2) | 12, up to high |
| [Use RemCom to execute a command on a remote host](https://detection.studio/labs/replay?test=T1569.002-5) | 6, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [smbexec.py Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_hack_smbexec.yml) | SigmaHQ/sigma | 7045 with the `__output` redirect and `.bat & del` image path, plus the old `BTOBTO` name |
| [PsExec Service Child Process Execution as LOCAL SYSTEM](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_psexesvc_as_system.yml) | SigmaHQ/sigma | Children of `C:\Windows\PSEXESVC.exe` running as SYSTEM, for hosts without the System log |
| [PsExec Service File Creation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_sysinternals_psexec_service.yml) | SigmaHQ/sigma | The service binary written to disk, before 7045 exists |
| [PSExec and WMI Process Creations Block](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_asr_psexec_wmi.yml) | SigmaHQ/sigma | Defender ASR block event 1121 for `psexesvc.exe` and `wmiprvse.exe` |
| [Suspicious PsExec Execution - Zeek](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_smb_converted_win_susp_psexec.yml) | SigmaHQ/sigma | PsExec-style `-stdin`, `-stdout` and `-stderr` pipes on `IPC$` whose name isn't `PSEXESVC`, so renamed clones |
| [Remote shell execution via SMB admin share](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-remote%20shell%20execution%20via%20SMB%20admin%20share.yaml) | mdecrevoisier/SIGMA-detection-rules | 5145 for `cmd.exe` or PowerShell written to `ADMIN$`, with the source address (experimental) |
| [PSexec service installation](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-PSexec%20service%20install.yaml) | mdecrevoisier/SIGMA-detection-rules | 7045 and Security 4697 together, plus 4674 on the SC Manager object (experimental) |
| [SMBexec.py Execution](https://github.com/mbabinski/Sigma-Rules/blob/main/2024_RedCanary_ThreatDetectionReport/threat_impacket_smbexec_execution.yml) | mbabinski/Sigma-Rules | Red Canary's process creation version of the smbexec pattern (experimental) |

## References

- [SigmaHQ: PsExec Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_sysinternals_psexec.yml)
- [SigmaHQ: Suspicious Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_susp.yml)
- [SigmaHQ: Suspicious Service Installation Script](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_script.yml)
- [SigmaHQ: Meterpreter or Cobalt Strike getsystem service](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_meterpreter_or_cobaltstrike_getsystem_service_installation.yml)
- [SigmaHQ: New PDQDeploy Service, client side](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_pdqdeploy_runner.yml)
- [Impacket on GitHub](https://github.com/fortra/impacket)
- [ATT&CK T1569.002: Service Execution](https://attack.mitre.org/techniques/T1569/002/)
- [ATT&CK T1021.002: SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [Impacket: smbexec.py source](https://github.com/fortra/impacket/blob/master/examples/smbexec.py)
- [Synacktiv: Traces of Windows remote command execution](https://www.synacktiv.com/publications/traces-of-windows-remote-command-execution)
- [Intel 471: Threat hunting case study, PsExec](https://intel471.com/blog/threat-hunting-case-study-psexec)
