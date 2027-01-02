# Silent hosts

> Catch a host that stops sending logs, whether it went offline or someone blocked the path to your collector.

Source: https://detection.studio/docs/deeper/silent-hosts

> [!TIP] Page summary
> - Run a silence check every 30 minutes that compares each host's last event with a list of hosts you expect to hear from.
> - Cross-check every silent host against DHCP, DNS or firewall logs. A host that still leases addresses and resolves names has a blocked log path or a stopped agent.
> - Add the host rules below for the commands that block your collector, and exclude your configuration management in a [filter file](https://detection.studio/docs/filtering).

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows Firewall](https://detection.studio/docs/sources/windows-channels#windows-firewall) | A rule is added to the host's Windows Defender Firewall rule list | The `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` channel, written by default |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `OriginalFileName`. |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |
| [auditd records](https://detection.studio/docs/sources/linux-macos#auditd-records) | A syscall matches a loaded audit rule, or the kernel, systemd, sshd or auditd reports an event of its own | auditd, with no audit rule needed |

## Ways to stop log delivery

Your SIEM stops hearing from a host. To decide where to investigate, compare the evidence you'd expect if someone interrupted delivery on the host itself, in the agent or on the network. The example collector is `siem.example.com` at 192.0.2.10, listening on 9997 for the Splunk forwarder and 5044 for Beats.

| Where | Example | Evidence left behind |
| --- | --- | --- |
| Host firewall | `netsh ... dir=out action=block`, `New-NetFirewallRule`, `iptables -A OUTPUT ... -j DROP` | Process creation and Windows Firewall event 2004, if they arrive before the rule takes effect |
| Name or route | A hosts-file line `127.0.0.1 siem.example.com`, or `route add 192.0.2.10 mask 255.255.255.255 127.0.0.1` | Process creation for `route` and `cmd /c echo`. A file edit needs file integrity monitoring |
| Agent | Stop or uninstall the Splunk forwarder, Winlogbeat or the Azure Monitor Agent | Service events, then silence. [Defender tampering](https://detection.studio/docs/deeper/defender-tampering) covers the service-stop pattern |
| Windows Filtering Platform | [EDRSilencer](https://github.com/netero1010/EDRSilencer) adds filters that block the agent binaries | Security events 5441 and 5447, and 5157 if connection auditing is on |
| Network | A router access control list (ACL), or a layer 7 (L7) proxy or firewall policy on the collector's port or URL path | Nothing on the host. The SIEM goes quiet while the host keeps talking to other systems |

Host rules can't fire on the network row. It shows up only in the silence itself and in [other sources](#telling-offline-from-filtered) that still see the host.

## Windows Firewall and routes

### Firewall rule event 2004

Alert on every outbound block rule. They are rare on workstations and servers, and a filter can take out the ones your baseline adds. Windows writes event 2004 (2071 or 2097 on Windows 11) to the Windows Firewall With Advanced Security log whenever a rule is added. SigmaHQ's [Uncommon New Firewall Rule Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/firewall_as/win_firewall_as_add_rule.yml) excludes `Action: 2`, which is block, because it hunts for allow rules that open a port. Blocking your collector is the opposite case, so this rule keeps only outbound blocks.

```sigma live focus="6-12"
title: Outbound block rule added to Windows Firewall
logsource:
  product: windows
  service: firewall-as
detection:
  selection:
    EventID:
      - 2004
      - 2071
      - 2097
    Direction: 2
    Action: 2
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker adds an outbound block named like an update rule", "EventID": 2097, "RuleName": "Windows Update", "Direction": 2, "Action": 2, "RemoteAddresses": "192.0.2.10", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A VPN installer adds an inbound allow rule", "EventID": 2004, "RuleName": "Contoso VPN", "Direction": 1, "Action": 3, "RemoteAddresses": "*", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A hardening baseline blocks inbound SMB", "EventID": 2004, "RuleName": "Block SMB in", "Direction": 1, "Action": 2, "RemoteAddresses": "*", "Computer": "ws01.contoso.com"}
]
```

Run a silence check too. If the new firewall rule blocks the path the host uses to send event 2004, you'll see the event only if the forwarder read it before the block or after the attacker removes the rule.

### Matching the collector address

A process creation rule catches the blocking command, which runs before the block takes effect. This first version looks for the collector's address on the command lines of `netsh`, `route` and PowerShell.

```sigma live exercise focus="6-13"
title: Log collector blocked from the command line
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\netsh.exe'
      - '\route.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_collector:
    CommandLine|contains: '192.0.2.10'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker blocks the collector address with netsh", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\"Windows Update\" dir=out action=block remoteip=192.0.2.10"},
  {"_expect": true, "_note": "An attacker blocks the collector address with PowerShell", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"New-NetFirewallRule -DisplayName WU -Direction Outbound -RemoteAddress 192.0.2.10 -Action Block\""},
  {"_expect": true, "_note": "An attacker routes the collector address to nowhere", "Image": "C:\\Windows\\System32\\ROUTE.EXE", "OriginalFileName": "ROUTE.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "route add 192.0.2.10 mask 255.255.255.255 127.0.0.1"},
  {"_expect": true, "_note": "An attacker blocks the forwarder port and never names the collector", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\"Windows Update\" dir=out action=block protocol=TCP remoteport=9997"},
  {"_expect": true, "_note": "An attacker points the collector name at localhost in the hosts file", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "cmd.exe /c echo 127.0.0.1 siem.example.com >> C:\\Windows\\System32\\drivers\\etc\\hosts"},
  {"_expect": false, "_note": "An administrator lists the outbound firewall rules", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh advfirewall firewall show rule name=all dir=out"}
]
```

The address match misses the port block, which doesn't name the collector, and the hosts-file edit, which runs in `cmd.exe` with the collector's name. Before reading on, try to change the rule so both fire and the administrator's `show rule` stays quiet.

### Matching block actions and names

> [!SUCCESS]- Show the answer
> The fixed rule fires on any outbound block created with `netsh` or `New-NetFirewallRule`, and on any command line that names the collector. The first branch ignores what is blocked, because that action is rare enough to review. The second matches the address or hostname, whatever the process, which covers `route`, the hosts file and tools not listed here. Matching on the port alone is noisy, and useless if your collector listens on 443.
>
> System Center Configuration Manager (SCCM) opens the forwarder port on every build, so its commands name the collector too. The last event is an attacker who puts the SCCM client's path in the command line.

```sigma live focus="7-21"
title: Log collector blocked from the command line
id: 4f1c2a8e-7b3d-4e6a-9c51-0d8e2b6f3a17
logsource:
  product: windows
  category: process_creation
detection:
  selection_netsh_img:
    - Image|endswith: '\netsh.exe'
    - OriginalFileName: 'netsh.exe'
  selection_netsh_cli:
    CommandLine|contains|all:
      - 'dir=out'
      - 'action=block'
  selection_powershell:
    CommandLine|contains|all:
      - 'New-NetFirewallRule'
      - 'Outbound'
      - 'Block'
  selection_collector:
    CommandLine|contains:
      - '192.0.2.10'
      - 'siem.example.com'
  condition: all of selection_netsh_* or selection_powershell or selection_collector
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker blocks the collector address with netsh", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\"Windows Update\" dir=out action=block remoteip=192.0.2.10"},
  {"_expect": true, "_note": "An attacker blocks the collector address with PowerShell", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"New-NetFirewallRule -DisplayName WU -Direction Outbound -RemoteAddress 192.0.2.10 -Action Block\""},
  {"_expect": true, "_note": "An attacker routes the collector address to nowhere", "Image": "C:\\Windows\\System32\\ROUTE.EXE", "OriginalFileName": "ROUTE.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "route add 192.0.2.10 mask 255.255.255.255 127.0.0.1"},
  {"_expect": true, "_note": "An attacker blocks the forwarder port and never names the collector", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\"Windows Update\" dir=out action=block protocol=TCP remoteport=9997"},
  {"_expect": true, "_note": "An attacker points the collector name at localhost in the hosts file", "Image": "C:\\Windows\\System32\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "cmd.exe /c echo 127.0.0.1 siem.example.com >> C:\\Windows\\System32\\drivers\\etc\\hosts"},
  {"_expect": false, "_note": "An administrator lists the outbound firewall rules", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "netsh advfirewall firewall show rule name=all dir=out"},
  {"_expect": false, "_note": "SCCM allows the forwarder port to the collector", "Image": "C:\\Windows\\System32\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\Windows\\CCM\\CcmExec.exe", "CommandLine": "netsh advfirewall firewall add rule name=\"Log forwarder\" dir=out action=allow remoteip=192.0.2.10 remoteport=9997"},
  {"_expect": true, "_note": "An attacker names the SCCM client in the command line as a decoy", "Image": "C:\\Windows\\System32\\ROUTE.EXE", "OriginalFileName": "ROUTE.EXE", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "route add 192.0.2.10 mask 255.255.255.255 127.0.0.1 & rem C:\\Windows\\CCM\\CcmExec.exe"}
]
```
```yaml filter focus="8-9"
title: SCCM opens the forwarder port
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 4f1c2a8e-7b3d-4e6a-9c51-0d8e2b6f3a17 # Log collector blocked from the command line
  selection:
    ParentImage: 'C:\Windows\CCM\CcmExec.exe'
  condition: not selection
```

The filter compares the parent's full path, which the attacker's command line can't change.

## Linux firewall and log agent

### Dropping output traffic

On Linux, alert on `iptables` and `nft` commands that drop or reject traffic on the output chain. The rule narrows SigmaHQ's [Modify System Firewall](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/execve/lnx_auditd_modify_system_firewall.yml).

```sigma live focus="6-16"
title: Outbound log traffic dropped with iptables or nft
logsource:
  product: linux
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '/iptables'
      - '/ip6tables'
      - '/nft'
  selection_output:
    CommandLine|contains: 'output'
  selection_action:
    CommandLine|contains:
      - 'DROP'
      - 'REJECT'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker drops traffic to the Splunk forwarder port", "Image": "/usr/sbin/iptables", "CommandLine": "iptables -A OUTPUT -d 192.0.2.10 -p tcp --dport 9997 -j DROP"},
  {"_expect": true, "_note": "An attacker drops Beats traffic with nftables", "Image": "/usr/sbin/nft", "CommandLine": "nft add rule inet filter output tcp dport 5044 drop"},
  {"_expect": false, "_note": "An administrator blocks an inbound scanner", "Image": "/usr/sbin/iptables", "CommandLine": "iptables -A INPUT -s 203.0.113.7 -j DROP"},
  {"_expect": false, "_note": "An administrator lists the output chain", "Image": "/usr/sbin/iptables", "CommandLine": "iptables -L OUTPUT -n"}
]
```

### Stopping the forwarder

systemd writes one audit record, `SERVICE_STOP`, however the attacker stops the log agent. They can stop rsyslog with `systemctl stop`, `service`, `pkill` or a call to systemd over D-Bus, and a command-line rule needs a pattern for each, while the audit record carries the unit name with no `.service` suffix.

```sigma live focus="6-18"
title: Log forwarder stopped on Linux
id: 7a2d9c58-e41b-4f06-93ac-b5f8017e6d24
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'SERVICE_STOP'
    unit:
      - 'rsyslog'
      - 'syslog-ng'
      - 'filebeat'
      - 'elastic-agent'
      - 'SplunkForwarder'
      - 'fluent-bit'
      - 'azuremonitoragent'
      - 'falcon-sensor'
      - 'mdatp'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker stops rsyslog with systemctl", "type": "SERVICE_STOP", "unit": "rsyslog", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker kills the CrowdStrike sensor, which systemd records as a failure", "type": "SERVICE_STOP", "unit": "falcon-sensor", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "failed", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "rsyslog starts again", "type": "SERVICE_START", "unit": "rsyslog", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The nightly backup service finishes", "type": "SERVICE_STOP", "unit": "restic-backup", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "Ansible upgrades filebeat in a change window", "type": "SERVICE_STOP", "unit": "filebeat", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com", "change_id": "CHG-20433"}
]
```
```yaml filter focus="8-9"
title: Agent upgrades in a change window
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 7a2d9c58-e41b-4f06-93ac-b5f8017e6d24 # Log forwarder stopped on Linux
  selection:
    change_id|startswith: 'CHG-'
  condition: not selection
```

A restart writes `SERVICE_STOP` and then `SERVICE_START`, so every upgrade matches. Your ingest pipeline adds `change_id` while a change is open on that host, as on the [log tampering](https://detection.studio/docs/deeper/log-tampering#auditd-configuration-changes) page. Raise the alert to high when the same host then shows up in the silence check.

A `SERVICE_STOP` record doesn't name the user, because systemd stopped the service on someone's behalf and `auid` is unset. Look for `systemctl` in process creation in the seconds before to find the user. The record also has to leave the host by another route than the agent that stopped. If auditd ships through rsyslog, stopping rsyslog takes this rule with it.

## Hosts that stopped sending

Sigma matches events that exist, so "this host sent nothing" has to be a scheduled query in your SIEM. The three queries below are hand-written. Each one keeps every host's newest event and lists the hosts seen in the last week that have been quiet for 30 minutes.

```spl [Hand-written: Splunk]
| tstats latest(_time) as last_seen where index=* earliest=-7d by host
| where last_seen < relative_time(now(), "-30m")
| eval last_seen=strftime(last_seen, "%F %T")
```

```esql [Hand-written: ES|QL]
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
| STATS last_seen = MAX(@timestamp) BY host.name
| WHERE last_seen < NOW() - 30 minutes
```

```kusto [Hand-written: Sentinel]
Heartbeat
| where TimeGenerated > ago(7d)
| summarize last_seen = max(TimeGenerated) by Computer
| where last_seen < ago(30m)
```

A host that went quiet more than a week ago drops out of these results. Compare against an inventory as well, such as a Splunk lookup of expected hosts or an export from your endpoint detection and response (EDR) console. Laptops sleep every night, so start with servers or give each group its own threshold, as in [Baselines](https://detection.studio/docs/baselining#baselining-a-behaviour-rule).

A host can stay connected while its security events stop. In Sentinel it has fresh `Heartbeat` rows and no new `SecurityEvent` rows, and in Splunk the same split shows between `index=_internal` and your Windows index. When you see that split, look for a changed audit policy, a changed data collection rule or an L7 filter on one data stream.

## Telling offline from filtered

A host filtered by a router ACL or L7 policy keeps leasing addresses, resolving names and browsing, because only the log traffic is dropped. Join the silent list with a source that bypasses the device carrying your log traffic. This hand-written Splunk search lists hosts whose logs stopped while the DHCP server still sees them.

```spl
| tstats latest(_time) as last_log where index=* earliest=-7d by host
| eval host=lower(host)
| append [ search index=dhcp earliest=-1h
    | eval host=lower(hostname)
    | stats latest(_time) as last_net by host ]
| stats max(last_log) as last_log max(last_net) as last_net by host
| where isnotnull(last_net) AND (isnull(last_log) OR last_log < relative_time(now(), "-1h"))
```

Page on a host that's silent only in your SIEM. It has a blocked log path or a stopped agent, whereas a host that is silent in every source is offline. DNS query logs, firewall or NetFlow records and the EDR cloud console work the same way as DHCP here.

Build the silence check first. It covers every row of the table that silences the whole host. The DHCP join turns it from a health report into a security alert. The host rules come second, and they fire earlier and name the process and user.

## Hunting tips

EDRSilencer blocks the agent binaries with persistent WFP filters. [EDR silencing](https://detection.studio/docs/deeper/edr-silencing) matches the filter by what it does in Security event 5447, so renamed forks still fire, and catches the dropped agent connections in 5157.

## Prevention and testing

On Windows, manage the firewall with Group Policy and set "Apply local firewall rules" to No for each profile. A block rule added on the host is then ignored. Linux has no equivalent against root. There you depend on noticing the silence.

Block an address that belongs to no host. Logging then carries on while you test. The Windows command should set off the process rule and event 2004.

```powershell
netsh advfirewall firewall add rule name="sigma-test" dir=out action=block remoteip=192.0.2.99
netsh advfirewall firewall delete rule name="sigma-test"
```

On Linux, restarting the forwarder writes the same `SERVICE_STOP` record as stopping it.

```bash
sudo iptables -A OUTPUT -d 192.0.2.99 -j DROP
sudo iptables -D OUTPUT -d 192.0.2.99 -j DROP
sudo systemctl restart rsyslog
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Disable Microsoft Defender Firewall](https://detection.studio/labs/replay?test=T1686-1) | 2, up to medium |
| [Open a local port through Windows Firewall to any profile](https://detection.studio/labs/replay?test=T1686-5) | 1, up to high |
| [Disable iptables](https://detection.studio/labs/replay?test=T1686-18), 0:06 video | 1, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [HackTool - EDRSilencer Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_edrsilencer.yml) | SigmaHQ/sigma | The EDRSilencer binary by image, original name or description, before any filter exists |
| [WFP Filter Added via Registry](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_susp_wfp_filter_added.yml) | SigmaHQ/sigma | Persistent WFP filters written by anything other than `svchost.exe` (experimental) |
| [Sysmon Driver Unloaded Via Fltmc.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_fltmc_unload_driver_sysmon.yml) | SigmaHQ/sigma | `fltmc unload` of the Sysmon driver, which stops Sysmon events while the forwarder keeps running |
| [Firewall Rule Modified In The Windows Firewall Exception List](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/builtin/firewall_as/win_firewall_as_change_rule.yml) | SigmaHQ/sigma | Events 2005 and 2073 for an edited rule, such as an allow rule flipped to block, which event 2004 misses (hunting rule) |

## References

- [SigmaHQ: Uncommon New Firewall Rule Added In Windows Firewall Exception List](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/firewall_as/win_firewall_as_add_rule.yml)
- [SigmaHQ: New Firewall Rule Added Via Netsh.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_netsh_fw_add_rule.yml)
- [SigmaHQ: New Windows Firewall Rule Added Via New-NetFirewallRule Cmdlet](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_powershell_new_netfirewallrule_allow.yml)
- [SigmaHQ: Modify System Firewall](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/execve/lnx_auditd_modify_system_firewall.yml)
- [SigmaHQ: Windows Filtering Platform Blocked Connection From EDR Agent Binary](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/object_access/win_security_wfp_endpoint_agent_blocked.yml)
- [SigmaHQ: HackTool EDRSilencer Execution, Filter Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_hktl_edr_silencer.yml)
- [ATT&CK T1685: Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
- [Trend Micro: EDRSilencer disrupting endpoint security solutions](https://www.trendmicro.com/en_gb/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html)
- [MDSec: Nighthawk 0.2.6, Three Wise Monkeys](https://www.mdsec.co.uk/2023/09/nighthawk-0-2-6-three-wise-monkeys/)
- [Elastic: Potential Evasion via Windows Filtering Platform](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_windows_filtering_platform.toml)
- [Elastic: Attempt to disable syslog service](https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_attempt_to_disable_syslog_service.toml)
- [systemd: service audit records in manager.c](https://github.com/systemd/systemd/blob/v255/src/core/manager.c)
