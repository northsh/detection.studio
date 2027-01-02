# Volt Typhoon living off the land

> Catch hands-on-keyboard use of ntdsutil, netsh, wmic and event log tools on domain controllers by counting rare combinations per host and account.

Source: https://detection.studio/docs/advanced/volt-typhoon

> [!TIP] Page summary
> - Write each built-in tool habit (ntdsutil IFM, netsh port proxy, WMIC discovery, Security log searches, log clearing) as its own `level: informational` rule with a `name`.
> - Page on a `value_count` correlation when 3 different habits appear for one host and account within 24 hours.
> - Keep your AD backup job and monitoring agents in a [filter file](https://detection.studio/docs/filtering) by account and output path, so a stolen admin account still counts.
> - Send domain controller and VPN appliance logs to your SIEM first, as the intrusion starts at the appliance and ends on the domain controller.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `OriginalFileName`. |

## The campaign

A busy administrator on a domain controller can look much like Volt Typhoon if you only see one command at a time. The group gets in through an internet-facing appliance, signs in with valid accounts and works by hand with the tools Windows supplies. It brings almost no malware. A separate rule for each binary can fire so often that you end up tuning it away.

CISA, the NSA and the FBI say the People's Republic of China (PRC) state-sponsored group has been pre-positioning in US critical infrastructure networks for disruptive attacks on operational technology.

> [!FIELD] CISA AA24-038A, 2024
> The actor moved laterally to the domain controller over RDP with a domain administrator account. It ran `vssadmin` to create volume shadow copies and enumerated accounts with `net user` and `quser`. It used `netsh` to add a PortProxy entry on a server running PRTG. It kept a keylogger output file named `rult3uil.log` on domain controllers and selectively cleared Windows event logs to remove evidence. Its traffic left through end-of-life Cisco and NETGEAR SOHO routers running the KV botnet malware.

Volt Typhoon also uses built-in tools for discovery. In the 2023 advisory, AA23-144A, the group ran `Get-EventLog security -instanceid 4624` and `wevtutil` to find which accounts had signed in where, and `netsh interface portproxy show all` to read existing forwards. Microsoft's write-up names Fortinet FortiGuard devices as the initial access route. It names `ntdsutil` install-from-media (IFM) as the way the group copied the Active Directory database.

| Tradecraft | Built-in tool | Page with the single-technique rule |
| --- | --- | --- |
| Copy `ntds.dit` from a domain controller | `ntdsutil`, `vssadmin` | [NTDS.dit extraction](https://detection.studio/docs/deeper/ntds) |
| Forward a port to an internal host | `netsh interface portproxy` | [RDP tunnelling](https://detection.studio/docs/deeper/rdp-tunnelling) |
| Find recent logons | `Get-EventLog`, `wevtutil qe` | This page |
| Disk and process discovery | `wmic` | [WMI execution](https://detection.studio/docs/deeper/wmi-execution) |
| Remove traces | `wevtutil cl`, `Clear-EventLog` | [Log tampering](https://detection.studio/docs/deeper/log-tampering) |

## Attack chain

<Flow :steps="[{ label: 'Edge appliance', kind: 'host', sub: 'Fortinet, Ivanti, Citrix' }, { label: 'Valid account', kind: 'account', sub: 'VPN, then RDP', via: 'stolen credentials' }, { label: 'Discovery', kind: 'action', sub: 'wmic, net, Get-EventLog', group: 'Domain controller' }, { label: 'ntdsutil IFM', kind: 'process', sub: 'AD database copy', group: 'Domain controller', accent: true }, { label: 'Cover and relay', kind: 'action', branches: [{ label: 'Port proxy', kind: 'action', sub: 'netsh portproxy add' }, { label: 'Log clearing', kind: 'action', sub: 'selected event logs' }, { label: 'SOHO routers', kind: 'host', sub: 'KV botnet exit' }] }]" />

Every step after the appliance runs a signed Microsoft binary with an administrator's token. Your endpoint detection and response (EDR) tool sees each one, and almost none of them is malicious alone.

## Common rule failures

Most teams who read the advisory start with a rule that alerts when the tools themselves run, with the search limited to domain controllers. Try these events.

```sigma live exercise
title: Built-in admin tool on a domain controller
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\ntdsutil.exe'
      - '\netsh.exe'
      - '\wmic.exe'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "IFM snapshot in short notation", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "CommandLine": "ntdsutil \"ac i ntds\" i \"c full C:\\Windows\\Temp\\pss\" q q"},
  {"_expect": true, "_note": "Port proxy to an internal web server", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=9999 connectaddress=192.0.2.20 connectport=8443"},
  {"_expect": true, "_note": "PowerShell search for logons", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell -c \"Get-EventLog security -instanceid 4624 -newest 200\""},
  {"_expect": false, "_note": "Admin checks the firewall profiles", "Computer": "DC02.contoso.com", "User": "CONTOSO\\adm-mpatel", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh advfirewall show allprofiles"},
  {"_expect": false, "_note": "Configuration Manager client schedule", "Computer": "DC02.contoso.com", "User": "NT AUTHORITY\\SYSTEM", "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "OriginalFileName": "wmic.exe", "CommandLine": "wmic /namespace:\\\\root\\ccm path sms_client call TriggerSchedule \"{00000000-0000-0000-0000-000000000021}\""}
]
```

The tool rule pages on the firewall check and the Configuration Manager schedule, and it misses the PowerShell logon search. Tighten each rule by command line and it still fires on your own administrators every week. The SOC (security operations centre) learns to close them. Before reading on, try to keep all three habits visible without paging on any one of them.

## How to fix it

> [!SUCCESS]- Show the answer
> Each habit becomes a quiet rule, and a correlation pages when one account on one host shows several of them. The pattern is the same as [Weak signals](https://detection.studio/docs/correlation#chaining-weak-signals), and the [scoring rules](https://detection.studio/docs/behaviour#scoring-rules) table explains the field choice. `OriginalFileName` and the IFM verb score at level 3 and 4, where an attacker can't rename their way out, and a 24-hour window suits an operator who types a few commands an hour.

```sigma live focus="90-107"
title: ntdsutil install-from-media snapshot
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f01
name: vt_ntds_ifm
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\ntdsutil.exe'
    - OriginalFileName: 'ntdsutil.exe'
  selection_cli:
    CommandLine|contains:
      - 'ifm'
      - 'c full'
      - 'create full'
  condition: all of selection_*
level: informational
---
title: netsh port proxy change
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f02
name: vt_portproxy
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\netsh.exe'
    - OriginalFileName: 'netsh.exe'
  selection_cli:
    CommandLine|contains:
      - 'portproxy'
      - ' i p '
  condition: all of selection_*
level: informational
---
title: WMIC disk or process discovery
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f03
name: vt_wmic_discovery
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\WMIC.exe'
    - OriginalFileName: 'wmic.exe'
  selection_cli:
    CommandLine|contains:
      - 'logicaldisk'
      - ' volume'
      - 'process call create'
      - '/node:'
  condition: all of selection_*
level: informational
---
title: Security log searched for logons
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f04
name: vt_logon_search
logsource:
  product: windows
  category: process_creation
detection:
  selection_ps:
    CommandLine|contains|all:
      - 'Get-EventLog'
      - 'security'
  selection_wevtutil:
    CommandLine|contains|all:
      - 'wevtutil'
      - ' qe '
      - 'security'
  condition: 1 of selection_*
level: informational
---
title: Event log cleared from the command line
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f05
name: vt_log_clear
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil:
    CommandLine|contains|all:
      - 'wevtutil'
      - ' cl '
  selection_ps:
    CommandLine|contains: 'Clear-EventLog'
  condition: 1 of selection_*
level: informational
---
title: Rare built-in tools on one host and account
name: vt_lotl_combination
correlation:
  type: value_count
  rules:
    - vt_ntds_ifm
    - vt_portproxy
    - vt_wmic_discovery
    - vt_logon_search
    - vt_log_clear
  group-by:
    - Computer
    - User
  timespan: 24h
  condition:
    field: event_type
    gte: 3
level: high
```
```json events
[
  {"_expect": true, "_note": "IFM snapshot in short notation", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "CommandLine": "ntdsutil \"ac i ntds\" i \"c full C:\\Windows\\Temp\\pss\" q q"},
  {"_expect": true, "_note": "Port proxy in short notation", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh i p a v l=9999 listena=0.0.0.0 connectp=8443 c=192.0.2.20"},
  {"_expect": true, "_note": "PowerShell search for logons", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell -c \"Get-EventLog security -instanceid 4624 -newest 200\""},
  {"_expect": true, "_note": "Clears the PowerShell log afterwards", "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "CommandLine": "wevtutil cl \"Windows PowerShell\""},
  {"_expect": true, "_note": "Admin disk check, one habit, counted", "Computer": "DC02.contoso.com", "User": "CONTOSO\\adm-mpatel", "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "OriginalFileName": "wmic.exe", "CommandLine": "wmic logicaldisk get caption,freespace,size"},
  {"_expect": false, "_note": "Nightly AD backup, filtered", "Computer": "DC02.contoso.com", "User": "CONTOSO\\svc-adbackup", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "CommandLine": "ntdsutil \"activate instance ntds\" ifm \"create sysvol full D:\\IFMBackup\\nightly\" quit quit"},
  {"_expect": false, "_note": "Admin checks the firewall profiles", "Computer": "DC02.contoso.com", "User": "CONTOSO\\adm-mpatel", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh advfirewall show allprofiles"}
]
```
```yaml filter focus="8-11"
title: Nightly AD backup with IFM
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f01 # ntdsutil install-from-media snapshot
  selection:
    User: 'CONTOSO\svc-adbackup'
    CommandLine|contains: ' D:\IFMBackup\'
  condition: not selection
```
```json replay
[
  {"note": "Three of the habits from one account, two hours apart", "alert": true, "every": "2h", "events": [
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\netsh.exe", "CommandLine": "netsh i p a v l=9999 listena=0.0.0.0 connectp=8443 c=192.0.2.20"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "CommandLine": "ntdsutil \"ac i ntds\" i \"c full C:\\Windows\\Temp\\pss\" q q"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\wevtutil.exe", "CommandLine": "wevtutil cl \"Windows PowerShell\""}
  ]},
  {"note": "An admin checks disks all day, which is one habit", "alert": false, "every": "30m", "events": [
    {"_times": 16, "Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-mpatel", "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe", "CommandLine": "wmic logicaldisk get caption,freespace,size"}
  ]},
  {"note": "The same three habits spread over three days", "alert": false, "every": "30h", "events": [
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\netsh.exe", "CommandLine": "netsh i p a v l=9999 listena=0.0.0.0 connectp=8443 c=192.0.2.20"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\ntdsutil.exe", "CommandLine": "ntdsutil \"ac i ntds\" i \"c full C:\\Windows\\Temp\\pss\" q q"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\adm-jlee", "Image": "C:\\Windows\\System32\\wevtutil.exe", "CommandLine": "wevtutil cl \"Windows PowerShell\""}
  ]}
]
```

`DC01` reaches four habits for `adm-jlee` and pages. `DC02` shows one habit for `adm-mpatel`, below the threshold. The backup filter needs both the service account and the output folder. An attacker who steals `svc-adbackup` and writes the snapshot to `C:\Windows\Temp` still counts. In the last replayed run, the same three habits spread over three days stay under the 24-hour window, so an operator that patient needs a second correlation with a longer one.

Group by `User` as well as `Computer`. Several admins work on the same domain controller each day. If your process events carry only the SID or logon ID, add a [pipeline](https://detection.studio/docs/data-quality/field-mapping) that maps it to `User` before you trust the count.

## Hunting tips

- Run `netsh interface portproxy show all` on every server, or stack-count the values under `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp` from your EDR's registry inventory. Forwards outlive the session that made them, and the advisory found one on a PRTG monitoring server.
- Search domain controllers for `ntds.dit` copies staged under `C:\Windows\Temp`, a `systeminfo.dat` under `C:\Users\Public\Documents`, and an outdated `comsvcs.dll` in a non-standard folder. All three appear in the advisories.
- Read the ESENT events 216, 325, 326 and 327 in the Application log of each domain controller. `ntdsutil` IFM writes them even when the command line was not logged.
- Join RDP logons (4624 `LogonType` 10) to domain controllers against your VPN appliance logs. An admin account that comes in from the VPN pool at 03:00 and opens a session on `DC01` deserves a look before any rule fires.
- Treat indicators of compromise (IOCs) from the advisory as a one-off sweep. The KV botnet routers rotate, and the tradecraft described here outlasts them.

## Lab plan

> [!NOTE] Labs
> Each step runs on a lab domain controller with Sysmon, command-line auditing (4688) and PowerShell script block logging (4104) turned on. The recorded telemetry goes back into the rules above.

| Step | Command | Telemetry expected | Rule that should fire |
| --- | --- | --- | --- |
| 1 | RDP from a VPN-pool address with a domain admin account | 4624 `LogonType` 10, VPN appliance session log | None, VPN-to-RDP join in the hunting tips |
| 2 | `wmic logicaldisk get caption,filesystem,freespace,size,volumename` | Sysmon 1, 4688 | `vt_wmic_discovery`, SigmaHQ WMIC volume recon |
| 3 | `powershell -c "Get-EventLog security -instanceid 4624 -newest 200"` | Sysmon 1, 4688, 4104 | `vt_logon_search`, SigmaHQ EventLog recon |
| 4 | `ntdsutil "ac i ntds" i "c full C:\Windows\Temp\lab" q q` | Sysmon 1, 4688, ESENT 216, 325, 326, 327 | `vt_ntds_ifm`, SigmaHQ Ntdsutil Abuse |
| 5 | `wmic process call create "ntdsutil \"ac i ntds\" i \"c full C:\Windows\Temp\lab2\" q q"` | `ntdsutil` with `WmiPrvSE.exe` as parent | `vt_ntds_ifm`, `vt_wmic_discovery` |
| 6 | `netsh interface portproxy add v4tov4 listenport=9999 connectaddress=192.0.2.20 connectport=443` | Sysmon 1, Sysmon 13 under `PortProxy\v4tov4\tcp` | `vt_portproxy`, SigmaHQ PortProxy registry |
| 7 | `wevtutil cl "Windows PowerShell"` | Sysmon 1, System 104 | `vt_log_clear`, the [log tampering](https://detection.studio/docs/deeper/log-tampering) rules |
| 8 | Steps 2 to 7 as one account within an hour | All of the above | `vt_lotl_combination` |

Run step 8 a second time spread over 20 hours, so the lab also shows whether the 24-hour window holds up against a slower operator.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Dump Active Directory Database with NTDSUtil](https://detection.studio/labs/replay?test=T1003.003-3) | 1, up to medium |
| [Create Volume Shadow Copy remotely with WMI](https://detection.studio/labs/replay?test=T1003.003-5) | 1, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [New Port Forwarding Rule Added Via Netsh.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_netsh_port_forwarding.yml) | SigmaHQ/sigma | `netsh` port proxy `add` in long and short notation (test) |
| [New PortProxy Registry Entry Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_event/registry_event_portproxy_registry_key.yml) | SigmaHQ/sigma | Writes under `Services\PortProxy\v4tov4\tcp\`, whatever tool made them (test) |
| [System Disk And Volume Reconnaissance Via Wmic.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmic_recon_volume.yml) | SigmaHQ/sigma | `wmic` asking for volume and logical disk details, citing Volt Typhoon (test) |
| [Potentially Suspicious EventLog Recon Activity Using Log Query Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_content_recon.yml) | SigmaHQ/sigma | `Get-EventLog`, `Get-WinEvent`, `wevtutil qe` and WMI queries for 4624 and RDP events (test) |
| [EventLog Query Requests By Builtin Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_event_log_query.yml) | SigmaHQ/sigma | Any event log query from the same tools, for hunting (test) |
| [Suspicious Usage Of Active Directory Diagnostic Tool (ntdsutil.exe)](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ntdsutil_susp_usage.yml) | SigmaHQ/sigma | `ntdsutil` with `activate instance ntds` in any abbreviation, and snapshot mounts (test) |
| [Ntdsutil Abuse](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/application/esent/win_esent_ntdsutil_abuse.yml) | SigmaHQ/sigma | ESENT events 216, 325, 326 and 327 that name `ntds.dit` (test) |
| [IFM creation detected from commandline](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-IFM%20created%20(command).yaml) | mdecrevoisier/SIGMA-detection-rules | `ntdsutil` and `dsdbutil` IFM in long and short notation, on 4688 field names (experimental) |
| [RDP tunneling configuration enabled for port forwarding](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-rdp/win-rdp-tunneling%20configuration%20enabled%20for%20port%20forwarding%20(command).yaml) | mdecrevoisier/SIGMA-detection-rules | `netsh` port proxy `add` and `reset`, on 4688 field names (experimental) |

## References

- [CISA: PRC state-sponsored actors compromise and maintain persistent access to U.S. critical infrastructure (AA24-038A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a)
- [CISA: PRC state-sponsored cyber actor living off the land to evade detection (AA23-144A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)
- [ACSC: PRC state-sponsored actors compromise and maintain persistent access to U.S. critical infrastructure](https://www.cyber.gov.au/advisory/prc-state-sponsored-actors-compromise-and-maintain-persistent-access-us-critical-infrastructure)
- [Microsoft: Volt Typhoon targets US critical infrastructure with living-off-the-land techniques](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [Secureworks: Chinese cyberespionage group BRONZE SILHOUETTE targets US government and defense organizations](https://web.archive.org/web/20230601025540/https://www.secureworks.com/blog/chinese-cyberespionage-group-bronze-silhouette-targets-us-government-and-defense-organizations)
- [US Department of Justice: US government disrupts botnet the People's Republic of China used to conceal hacking of critical infrastructure](https://www.justice.gov/opa/pr/us-government-disrupts-botnet-peoples-republic-china-used-conceal-hacking-critical)
- [MITRE ATT&CK: Volt Typhoon (G1017)](https://attack.mitre.org/groups/G1017)
