---
icon: hunt
title: Remote service creation
description: Catch PsExec-style lateral movement from the System log event 7045 on the target host.
badges: ["7045", "PsExec", "Impacket", "filters"]
attack: ["T1021.002", "T1569.002"]
---

> [!TIP] Do this
> 1. Collect the System log and alert on event 7045 whose `ImagePath` runs a shell, sits in `C:\Windows` outside `System32`, or names `PSEXESVC`.
> 2. Exclude your deployment tool by service name and install folder together in a [filter file](/docs/pipelines/filters).

## Events on the target

PsExec, Impacket and Cobalt Strike look different from the operator's chair, but they all do the same thing on the target. They copy a payload over the `ADMIN$` share, or put a command line straight into the service definition, and then ask the Service Control Manager to create and start the service. That request is what you detect, because the Service Control Manager writes event 7045 to the target's System log, with `Provider_Name` `Service Control Manager`, whichever tool made it. [T1569.002](https://attack.mitre.org/techniques/T1569/002/) and [T1021.002](https://attack.mitre.org/techniques/T1021/002/) cover the pair.

| Tool | `ServiceName` | `ImagePath` |
| --- | --- | --- |
| Sysinternals PsExec | `PSEXESVC` | `%SystemRoot%\PSEXESVC.exe` |
| Impacket `psexec.py` | 4 random letters | `%systemroot%\<8 random letters>.exe` |
| Impacket `smbexec.py` | 8 random letters | `%COMSPEC% /Q /c echo <cmd> ^> \\%COMPUTERNAME%\C$\__output_<random> ...` |
| Cobalt Strike service payload | random | `\\127.0.0.1\ADMIN$\<random>.exe` |
| Cobalt Strike `getsystem` | random | `%COMSPEC% /c echo <hex> > \\.\pipe\<name>` |

The `%COMSPEC%` and `\\127.0.0.1\ADMIN$\` forms come from SigmaHQ's [Meterpreter or Cobalt Strike getsystem rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_meterpreter_or_cobaltstrike_getsystem_service_installation.yml) and the [Impacket lateral movement rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_impacket_lateral_movement.yml). Most of these tools randomise the service name, so `ServiceName` is useless as an indicator, and the rule has to look at the image path instead, which keeps the same shape from run to run.

## Common rule failures

This is the rule most teams write first, which looks for PsExec by name plus a shell in the image path.

```sigma live targets="splunk,esql@ecs_windows" focus="6-14"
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

The fixed rule has one selection for each shape in the table. `selection_shell` adds `%COMSPEC%`, the variable Impacket and Cobalt Strike write in place of `cmd.exe`. `selection_windir` catches any service binary dropped into the Windows folder over `ADMIN$`, which covers PsExec and Impacket without naming either. `filter_main_os` removes the drivers and system services that legitimately live in `System32`.

```sigma live targets="splunk,esql@ecs_windows" focus="10-25"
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

PsExec should stay in scope rather than on an allowlist. An administrator using it from a jump host takes five seconds to triage, and an attacker using it's the alert you most want from this rule. Allowlist your deployment tools by folder instead, one filter file each, so a reviewer can see every exception in one directory.

`selection_windir` also fires on a legitimate installer that drops into `C:\Windows`, so you should check the first week of results and add filters before you raise the level. SigmaHQ splits the same idea across [suspicious service paths](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_susp.yml), [script in a service](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_script.yml) and [PsExec](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_sysinternals_psexec.yml). You're better off with the single rule above, as you tune it in one place. For the WMI route to the same result, see [WMI remote execution](/docs/deeper/wmi-execution).

PsExec-style tools talk to the new service over a named pipe, and Cobalt Strike's default pipe names are a cheaper signal on the same intrusion, as [named pipes](/docs/deeper/named-pipes) shows. Most of these tools also authenticate with a stolen NTLM hash, which [pass-the-hash](/docs/deeper/pass-the-hash) catches on the target's logon events.

## References

- [SigmaHQ: PsExec Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_sysinternals_psexec.yml)
- [SigmaHQ: Suspicious Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_susp.yml)
- [SigmaHQ: Suspicious Service Installation Script](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_susp_service_installation_script.yml)
- [SigmaHQ: Meterpreter or Cobalt Strike getsystem service](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_meterpreter_or_cobaltstrike_getsystem_service_installation.yml)
- [SigmaHQ: New PDQDeploy Service, client side](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_pdqdeploy_runner.yml)
- [Impacket on GitHub](https://github.com/fortra/impacket)
- [ATT&CK T1569.002: Service Execution](https://attack.mitre.org/techniques/T1569/002/)
- [ATT&CK T1021.002: SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
