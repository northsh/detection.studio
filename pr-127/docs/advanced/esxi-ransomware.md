# ESXi ransomware

> Catch a crew that talks its way into vCenter, turns on SSH, powers off every VM and runs an encryptor on the hypervisor, using ESXi and vCenter logs.

Source: https://detection.studio/docs/advanced/esxi-ransomware

> [!TIP] Page summary
> - Forward ESXi `shell.log`, `auth.log` and `hostd.log` and vCenter events to your SIEM, and give them an in-house Sigma logsource with a page pipeline, as [coverage](https://detection.studio/docs/coverage/scoping#choosing-sources-by-technique) shows. SigmaHQ's ESXi rules expect Linux process events that an ESXi host doesn't produce.
> - Alert on `vim-cmd vmsvc/power.off`, `esxcli vm process kill` and `execInstalledOnly` set to false in `shell.log`, and keep your patch automation in a [filter file](https://detection.studio/docs/filtering).
> - Alert when vCenter starts SSH on a host. Outside a change window, it's the step before the encryptor.
> - Turn on lockdown mode and `execInstalledOnly` with Secure Boot, so a root SSH session is refused and an unsigned encryptor doesn't start.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |
| [ESXi `shell.log`](https://detection.studio/docs/sources/servers#esxi-shell-log) | A user types a command in the ESXi Shell, including over an SSH session | The host's logs, [forwarded over syslog](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances) |
| [vCenter events](https://detection.studio/docs/sources/servers#vcenter-events) | Someone logs in to vCenter, or an administrative or automated change is made to a host, VM or cluster | vCenter's own log, [forwarded over syslog](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances) |

## The campaign

Scattered Spider (UNC3944, Octo Tempest) gets into vSphere through your help desk and doesn't need an exploit. The actor phones as an employee, gets a password reset, and finds the name of a vSphere admin on SharePoint or a wiki. Then it calls again as that admin. With those rights it adds an account to `ESX Admins`, logs in to vCenter, enables SSH on each ESXi host and resets root. The hypervisor has no EDR (endpoint detection and response) agent, so the last steps run where your Windows telemetry can't see them.

> [!FIELD] Google Threat Intelligence Group, 2025
> UNC3944 pushed its encryptor to `/tmp` over SCP, powered off every VM with `vim-cmd`, and listed the VMs to skip in `list.txt`. It turned the kernel guard off, which applies after a reboot, and started the payload with a four-hour delay.
>
> ```bash
> esxcli system settings kernel set -s execInstalledOnly -v FALSE
> nohup sh -c 'sleep 14400 && /encrypt_.out -pass [REDACTED] -skip_vms /list.txt' &
> ```
>
> Before encrypting, it powered off a domain controller, attached its disk to an orphaned VM and copied `NTDS.dit`.

Membership of `ESX Admins` gave several crews full admin on domain-joined ESXi hosts (CVE-2024-37085), and Microsoft reported in 2024 that Storm-0506, Storm-1175, Octo Tempest and Manatee Tempest used it before they deployed Akira or Black Basta. CISA's July 2025 update to advisory AA23-320A names DragonForce as Scattered Spider's latest ransomware and says it encrypts VMware ESXi servers. The [NTDS theft](https://detection.studio/docs/deeper/ntds) and [backup deletion](https://detection.studio/docs/deeper/shadow-copies) in these intrusions have their own pages.

## Attack chain

<Flow :steps="[
  { label: 'Help desk call', kind: 'action', sub: 'admin password reset' },
  { label: 'ESX Admins', kind: 'action', sub: 'AD group membership', via: 'net group /add' },
  { label: 'vCenter login', kind: 'action', sub: 'GUI as admin', group: 'vCenter' },
  { label: 'SSH enabled', kind: 'action', sub: 'root password reset', group: 'vCenter' },
  { label: 'ESXi shell', kind: 'host', via: 'SSH as root', branches: [
    { label: 'VMs off', kind: 'action', sub: 'vim-cmd power.off' },
    { label: 'Guard off', kind: 'action', sub: 'execInstalledOnly FALSE' },
    { label: 'Encryptor', kind: 'process', sub: 'nohup, sleep 14400', accent: true },
  ] },
]" />

Use the table to check whether you collect the record for each step. You may need to follow the same incident from a domain controller through vCenter to the ESXi host.

| Step | Log | Evidence |
| --- | --- | --- |
| Password reset and group change | Security on domain controllers | 4724, then 4728 or 4732 on `ESX Admins` or `vSphere Admins` |
| vCenter login and reboot | vCenter events | `UserLoginSessionEvent`, `ApplianceRebootEvent` |
| SSH on the host | vCenter events | `vim.event.HostServiceStartedEvent` or `esx.audit.ssh.enabled`, and a firewall change |
| Root login | ESXi `auth.log` | `SSH session was opened for 'root@...'` |
| Commands | ESXi `shell.log` | Commands typed in an interactive ESXi Shell, over SSH or at the console |
| Disk swap | ESXi `hostd.log`, vCenter events | `VmReconfiguredEvent` between a power off and a power on |

## Common rule failures

If you already run SigmaHQ's nine `esxcli` rules, check which events they expect. All nine specify `product: linux` and `category: process_creation`. ESXi doesn't run auditd or EDR, so it doesn't produce those Linux process events.

On ESXi the commands appear in `shell.log`. Compare the fields in the rule with the ones your syslog parser has extracted from `shell.log` below, namely `host`, `user` and `command`.

```sigma live exercise
title: ESXi VM kill via esxcli
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/esxcli'
    CommandLine|contains|all:
      - 'vm process'
      - 'kill'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "UNC3944-style mass power off over SSH", "host": "esxi01.contoso.com", "user": "root", "command": "vim-cmd vmsvc/power.off 12"},
  {"_expect": true, "_note": "Force kill of a running VM", "host": "esxi01.contoso.com", "user": "root", "command": "esxcli vm process kill --type=force --world-id=1053345"},
  {"_expect": true, "_note": "Kernel guard turned off before the reboot", "host": "esxi02.contoso.com", "user": "root", "command": "esxcli system settings kernel set -s execInstalledOnly -v FALSE"},
  {"_expect": false, "_note": "An admin lists VM network interfaces", "host": "esxi02.contoso.com", "user": "alice", "command": "esxcli network vm list"}
]
```

The `esxcli` rule matches none of the attack lines. It names fields that `shell.log` doesn't have, and the UNC3944 power off used `vim-cmd`, which the `esxcli` rules don't cover. Before reading on, try to write a rule on an in-house logsource that catches all three attack lines and stays quiet on the admin.

## How to fix it

> [!SUCCESS]- Show the answer
> Give the ESXi shell its own logsource, `product: vmware` and `service: esxi_shell`, and write the rule against the fields your parser produces. The page pipelines below point it at an index in Splunk and a data stream in Elastic, the same way [coverage](https://detection.studio/docs/coverage/scoping#defining-an-in-house-log-source) does for an audit log SigmaHQ has not heard of.

```sigma live focus="3-17"
title: VM power off or kernel guard change in the ESXi shell
id: 9d2f4c61-3b7a-4e15-8c0d-6a1e5f2b7c93
logsource:
  product: vmware
  service: esxi_shell
  definition: ESXi shell.log over syslog, parsed into host, user and command
detection:
  selection_power:
    command|contains:
      - 'vmsvc/power.off'
      - 'vmsvc/power.shutdown'
      - 'vm process kill'
  selection_guard:
    command|contains|all:
      - 'execInstalledOnly'
      - 'false'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "UNC3944-style mass power off over SSH", "host": "esxi01.contoso.com", "user": "root", "command": "vim-cmd vmsvc/power.off 12"},
  {"_expect": true, "_note": "Force kill of a running VM", "host": "esxi01.contoso.com", "user": "root", "command": "esxcli vm process kill --type=force --world-id=1053345"},
  {"_expect": true, "_note": "Kernel guard turned off before the reboot", "host": "esxi02.contoso.com", "user": "root", "command": "esxcli system settings kernel set -s execInstalledOnly -v FALSE"},
  {"_expect": false, "_note": "An admin lists VM network interfaces", "host": "esxi02.contoso.com", "user": "alice", "command": "esxcli network vm list"},
  {"_expect": false, "_note": "Patch automation shuts a VM down", "host": "esxi03.contoso.com", "user": "svc-vmmaint", "command": "vim-cmd vmsvc/power.shutdown 7"}
]
```
```yaml filter focus="8-10"
title: Patch window VM shutdowns
logsource:
  product: vmware
  service: esxi_shell
filter:
  rules:
    - 9d2f4c61-3b7a-4e15-8c0d-6a1e5f2b7c93 # VM power off or kernel guard change in the ESXi shell
  selection:
    user: 'svc-vmmaint'
    command|startswith: 'vim-cmd vmsvc/power.shutdown '
  condition: not selection
```
```yaml pipeline target="splunk"
name: ESXi and vCenter logs in Splunk
priority: 100
transformations:
  - id: esxi_shell_index
    type: add_condition
    conditions:
      index: esxi
      sourcetype: 'esxi:shell'
    rule_conditions:
      - type: logsource
        product: vmware
        service: esxi_shell
  - id: vcenter_index
    type: add_condition
    conditions:
      index: esxi
      sourcetype: 'vcenter:events'
    rule_conditions:
      - type: logsource
        product: vmware
        service: vcenter_events
```
```yaml pipeline target="esql"
name: ESXi and vCenter logs in Elastic
priority: 100
transformations:
  - id: vmware_ecs
    type: field_name_mapping
    mapping:
      command: process.command_line
      user: user.name
      host: host.name
      event_type: event.action
    rule_conditions:
      - type: logsource
        product: vmware
postprocessing:
  - id: esxi_shell_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-vmware.esxi_shell-*'
    rule_conditions:
      - type: logsource
        product: vmware
        service: esxi_shell
  - id: vcenter_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-vmware.vcenter-*'
    rule_conditions:
      - type: logsource
        product: vmware
        service: vcenter_events
```

The filter lets your patch account run graceful shutdowns and nothing else. A hard `power.off` from `svc-vmmaint` still alerts, and so does a root login that runs the same shutdown. An attacker with a reset root password will use that one.

### SSH started from vCenter

An alert when vCenter starts SSH catches the attacker before the shell opens. The rule below uses a second in-house service. The two pipelines above already route it.

```sigma live
title: SSH started on an ESXi host from vCenter
logsource:
  product: vmware
  service: vcenter_events
  definition: vCenter events over syslog, parsed into event_type, user, host and message
detection:
  selection:
    event_type:
      - 'vim.event.HostServiceStartedEvent'
      - 'vim.event.HostFirewallInfoChangedEvent'
      - 'esx.audit.ssh.enabled'
      - 'esx.audit.net.firewall.config.changed'
    message|contains: 'SSH'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "SSH turned on from the vCenter GUI", "event_type": "vim.event.HostServiceStartedEvent", "user": "CONTOSO\\temp-adm-bkdr", "host": "esxi01.contoso.com", "message": "Service SSH started on esxi01.contoso.com"},
  {"_expect": true, "_note": "SSH server firewall rule opened", "event_type": "vim.event.HostFirewallInfoChangedEvent", "user": "CONTOSO\\temp-adm-bkdr", "host": "esxi01.contoso.com", "message": "Firewall configuration has changed. Ruleset sshServer enabled"},
  {"_expect": true, "_note": "The vSphere 8 audit event for the same change", "event_type": "esx.audit.ssh.enabled", "user": "CONTOSO\\temp-adm-bkdr", "host": "esxi02.contoso.com", "message": "SSH access has been enabled"},
  {"_expect": false, "_note": "NTP restarted after a patch", "event_type": "vim.event.HostServiceStartedEvent", "user": "CONTOSO\\svc-vmmaint", "host": "esxi03.contoso.com", "message": "Service NTP Daemon started on esxi03.contoso.com"}
]
```

Turn SSH on for a lab host first. Check the event type and message wording your own vCenter sends. The `vim.event` names come from Google's UNC3944 guidance and the `esx.audit` ones from a community list of vSphere 8 events.

## Hunting tips

- Join `auth.log` and `shell.log` on the session's process ID, so every command carries the login and source IP behind it.
- Look for `nohup` with `sleep` in `shell.log`. A delayed start on a hypervisor has few admin uses, and UNC3944 waited four hours.
- Count `vmsvc/power.off` per host per minute. One is a fix, twenty is an outage.
- Chain `VmPoweredOffEvent` on a domain controller VM, a `VmReconfiguredEvent` on another VM that attaches its `.vmdk`, and `VmPoweredOnEvent` on the domain controller. It's the disk swap. After a clean shutdown, Windows also logs 6006 and 6005 inside the guest.
- Alert when ESXi syslog stops or its target changes. SigmaHQ's syslog rule has the same logsource problem.
- Turn on ESXi audit records (`Syslog.global.auditRecord.storageEnable`). They record a blocked binary's exit status `126` when `execInstalledOnly` stops an encryptor.

- [Log tampering](https://detection.studio/docs/deeper/log-tampering): Logs that are cleared, emptied or switched off.
- [Silent hosts](https://detection.studio/docs/deeper/silent-hosts): Hosts and forwarders that stop sending.

## Lab plan

> [!NOTE] Labs
> Each step in the upcoming Labs runs should produce the telemetry listed, and the rule named should fire on it.

| Step | Command on lab host `esxi01.lab.example.com` | Telemetry | Rule |
| --- | --- | --- | --- |
| 1 | Start SSH from vCenter, Host, Configure, Services | vCenter `HostServiceStartedEvent` | SSH started from vCenter |
| 2 | `ssh root@esxi01.lab.example.com` | `auth.log` session opened | None, `auth.log` to `shell.log` join |
| 3 | `vim-cmd vmsvc/getallvms` | `shell.log` | None, discovery only |
| 4 | `vim-cmd vmsvc/power.off <lab VM id>` | `shell.log`, `hostd.log`, vCenter `VmPoweredOffEvent` | VM power off or kernel guard change |
| 5 | `esxcli system settings kernel set -s execInstalledOnly -v FALSE` | `shell.log` | VM power off or kernel guard change |
| 6 | `scp hello.sh root@esxi01.lab.example.com:/tmp/`, then `nohup sh -c 'sleep 60 && /tmp/hello.sh' &` | `shell.log`, audit record with exit status `126` | Hunting, `nohup` with `sleep` |
| 7 | `vim-cmd vmsvc/power.shutdown <lab VM id>` as `svc-vmmaint` | `shell.log` | None, removed by the filter |

## Sigma rules on GitHub

Copy the detection logic of the ESXCLI rules below onto your `esxi_shell` logsource and rename `CommandLine` to your parser's field. All of them use `product: linux`.

| Rule | Repository | Covers |
| --- | --- | --- |
| [ESXi VM Kill Via ESXCLI](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_esxcli_vm_kill.yml) | SigmaHQ/sigma | `esxcli vm process ... kill` (test) |
| [ESXi VM List Discovery Via ESXCLI](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_esxcli_vm_discovery.yml) | SigmaHQ/sigma | `esxcli vm process list` before the kill (test) |
| [ESXi Syslog Configuration Change Via ESXCLI](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_esxcli_syslog_config_change.yml) | SigmaHQ/sigma | `esxcli system syslog config set`, which blinds your SIEM (test) |
| [ESXi Admin Permission Assigned To Account Via ESXCLI](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_esxcli_permission_change_admin.yml) | SigmaHQ/sigma | `esxcli system permission set` with the `Admin` role (test) |
| [ESXi Account Creation Via ESXCLI](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_esxcli_user_account_creation.yml) | SigmaHQ/sigma | `esxcli system account add` for a local backdoor (test) |
| [ESXi Storage Information Discovery Via ESXCLI](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_esxcli_storage_discovery.yml) | SigmaHQ/sigma | `esxcli storage` list and get calls, noisy on admin hosts (test) |
| [Potential Exploitation of CVE-2024-37085 - Suspicious ESX Admins Group Activity](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2024/Exploits/CVE-2024-37085/win_security_exploit_cve_2024_37085_esxi_admins_group.yml) | SigmaHQ/sigma | Security group events 4727 to 4756 that mention `ESX Admins` (test) |
| [Potential Exploitation of CVE-2024-37085 - Suspicious Creation Of ESX Admins Group](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2024/Exploits/CVE-2024-37085/proc_creation_win_exploit_cve_2024_37085_esxi_admins_group_creation.yml) | SigmaHQ/sigma | `net group ... /add /domain` or `New-ADGroup` for `ESX Admins` (test) |

## References

- [CISA: Scattered Spider, advisory AA23-320A](https://cisa.gov/news-events/cybersecurity-advisories/aa23-320a)
- [CISA: CISA and partners release updated advisory on Scattered Spider group](https://www.cisa.gov/news-events/alerts/2025/07/29/cisa-and-partners-release-updated-advisory-scattered-spider-group)
- [ASD: Scattered Spider](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/scattered-spider)
- [Google Threat Intelligence Group: Defending vSphere from UNC3944](https://cloud.google.com/blog/topics/threat-intelligence/defending-vsphere-from-unc3944)
- [Microsoft: Ransomware operators exploit ESXi hypervisor vulnerability for mass encryption](https://www.microsoft.com/en-us/security/blog/2024/07/29/ransomware-operators-exploit-esxi-hypervisor-vulnerability-for-mass-encryption/)
- [CrowdStrike: Hypervisor jackpotting part 2, eCrime actors increase targeting of ESXi servers with ransomware](https://www.crowdstrike.com/en-us/blog/hypervisor-jackpotting-ecrime-actors-increase-targeting-of-esxi-servers/)
- [Broadcom: Auditing ESXi Shell logins and commands](https://knowledge.broadcom.com/external/article/321910/auditing-esxi-shell-logins-and-commands.html)
- [Broadcom: Location and contents of ESXi log files](https://knowledge.broadcom.com/external/article/306962)
- [ATT&CK T1486: Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [TrustedSec: ESXiArgs, the code behind the ransomware](https://trustedsec.com/blog/esxiargs-the-code-behind-the-ransomware)
