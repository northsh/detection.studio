# NTP hijacking and time providers

> Catch an attacker who points a host at a rogue time source or loads a DLL through the Windows Time service.

Source: https://detection.studio/docs/deeper/ntp-hijacking

> [!TIP] Page summary
> - Alert on any write to a `DllName` value under `W32Time\TimeProviders`, and allow the two Microsoft DLLs by their exact registry data, not by key name.
> - Allow hypervisor time providers in a [filter file](https://detection.studio/docs/filtering), pinned to the installer process and the full DLL path.
> - Alert on `w32tm /config /manualpeerlist` and on edits to `chrony.conf`, `ntp.conf` and `timesyncd.conf` outside your config management.
> - On the firewall, alert on UDP 123 from servers to anything other than your approved time sources.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows registry values](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-13-registryevent-value-set) | Sysmon event 13: a process sets a registry value under a path the configuration includes | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 13 for the keys below, or an EDR sensor |
| [Linux file creation](https://detection.studio/docs/sources/linux-macos#linux-file-creation) | A program creates a new regular file through `open`, `openat` or `creat` | Sysmon for Linux event 11, which covers new files only, or an EDR sensor |

## Windows Time as a target

An attacker can persist through the Windows Time service by registering a DLL as a time provider. Providers live under `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\`, and the service loads every enabled one at startup, so a new subkey with a `DllName` pointing at a payload runs it inside `svchost.exe` as Local Service. That's [T1547.003](https://attack.mitre.org/techniques/T1547/003), and Metasploit ships a module for it. ATT&CK lists no procedure examples for it, so the rule has to stand on the registry data alone.

A change to the time server can also shift the clock on a host or across a domain without a single `Set-Date`. The table shows which systems will follow a clock that now takes its time from a server the attacker controls.

| Consumer | What a shifted clock does |
| --- | --- |
| Kerberos | Authentication can fail once the skew passes the domain's tolerance (five minutes by default) |
| TLS and code signing | Expired certificates look valid again, and new ones look not yet valid |
| TOTP codes | Codes drift out of the accepted window, or an old captured code falls back inside it |
| SIEM scheduled searches | Events carry the false time and fall outside the search window |

If you search for event 4616 at the moment the source changed, you won't find it. The clock moves later, through the Windows Time service. The 4616 rule on the [time tampering](https://detection.studio/docs/deeper/time-tampering) page excludes that service to cut noise.

Use the rules below to catch the configuration change. For the rollback in the last row, the linked page also shows an index-time check that works whatever caused the clock to move.

## Common rule failures

An obvious first version excludes the three built-in provider keys (`NtpClient`, `NtpServer` and `VMICTimeProvider`) by path, on the idea that the attack is a new subkey. The rule below does that with Sysmon event 13.

```sigma live exercise focus="6-14"
title: New time provider registered
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\Services\W32Time\TimeProviders\'
    TargetObject|endswith: '\DllName'
  filter_builtin:
    TargetObject|contains:
      - '\TimeProviders\NtpClient\'
      - '\TimeProviders\NtpServer\'
      - '\TimeProviders\VMICTimeProvider\'
  condition: selection and not filter_builtin
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker registers a new provider named AtomicTest", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\AtomicTest\\DllName", "Details": "C:\\Users\\Public\\AtomicTest.dll"},
  {"_expect": true, "_note": "An attacker overwrites the built-in NtpServer provider with their DLL", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpServer\\DllName", "Details": "C:\\Users\\Public\\AtomicTest.dll"},
  {"_expect": false, "_note": "A Windows update rewrites the stock NtpClient DLL path", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\servicing\\TrustedInstaller.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient\\DllName", "Details": "%systemroot%\\system32\\w32time.dll"}
]
```

Overwriting an existing provider gets past the rule. Only the new subkey alerts. Atomic Red Team's second test for T1547.003 does this, writing to the `DllName` of `NtpServer` and enabling it. Before reading on, try to keep the stock providers quiet while still catching a payload written into one of their keys.

## How to fix it

> [!SUCCESS]- Show the answer
> The key name says nothing about the DLL that loads. The fixed rule excludes on `Details` instead, the registry data, using the exact values SigmaHQ allows. `%systemroot%\system32\w32time.dll` is the stock value, and `C:\Windows\SYSTEM32\w32time.DLL` is the form Atomic Red Team's cleanup writes back. Match the whole value, so `C:\Users\Public\w32time.dll` still alerts.

```sigma live focus="10-15"
title: Time provider DLL set to an unknown path
id: 0d6f3a52-8c1e-4b7a-9f2d-5e4a1c7b3d90
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\Services\W32Time\TimeProviders\'
    TargetObject|endswith: '\DllName'
  filter_main_stock:
    Details:
      - '%systemroot%\system32\w32time.dll'
      - 'C:\Windows\SYSTEM32\w32time.DLL'
      - '%SystemRoot%\System32\vmictimeprovider.dll'
  condition: selection and not filter_main_stock
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker registers a new provider named AtomicTest", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\AtomicTest\\DllName", "Details": "C:\\Users\\Public\\AtomicTest.dll"},
  {"_expect": true, "_note": "An attacker overwrites the built-in NtpServer provider with their DLL", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpServer\\DllName", "Details": "C:\\Users\\Public\\AtomicTest.dll"},
  {"_expect": false, "_note": "A Windows update rewrites the stock NtpClient DLL path", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\servicing\\TrustedInstaller.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient\\DllName", "Details": "%systemroot%\\system32\\w32time.dll"},
  {"_expect": true, "_note": "An attacker drops a DLL named w32time.dll in a public folder", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\System32\\reg.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpServer\\DllName", "Details": "C:\\Users\\Public\\w32time.dll"},
  {"_expect": false, "_note": "The VMware Tools installer registers its time provider", "EventID": 13, "EventType": "SetValue", "Image": "C:\\Windows\\System32\\msiexec.exe", "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\vmwTimeProvider\\DllName", "Details": "C:\\Program Files\\VMware\\VMware Tools\\vmwTimeProvider\\vmwTimeProvider.dll"}
]
```
```yaml filter focus="8-12"
title: VMware Tools time provider
logsource:
  product: windows
  category: registry_set
filter:
  rules:
    - 0d6f3a52-8c1e-4b7a-9f2d-5e4a1c7b3d90 # Time provider DLL set to an unknown path
  selection:
    Image|endswith: '\Windows\System32\msiexec.exe'
    Details: 'C:\Program Files\VMware\VMware Tools\vmwTimeProvider\vmwTimeProvider.dll'
  condition: not selection
```

Pinning the VMware exclusion to `msiexec.exe` keeps the alert when any other process writes that value. It follows Elastic's prebuilt rule, which allows that exact DLL only from that writer. An attacker who overwrites a registered `vmwTimeProvider.dll` on disk writes no registry value. This rule misses it, and a file event on that path has to cover it. Keep hypervisor tools in the filter file. The rule then stays identical across the fleet, and each team adds its own guest tools.

## Hunting time source changes

Repointed clocks show up in `w32tm` command lines, the `W32Time` settings and the Linux time config files.

- The normal way to set a peer is `w32tm`, and in a domain it belongs on the PDC emulator:
  ```batch
  w32tm /config /manualpeerlist:<server> /syncfromflags:manual /update
  ```
  A process rule on `w32tm.exe` with `/manualpeerlist` or `/syncfromflags` is quiet enough to alert on. Treat a hit on any host other than the PDC emulator as hostile until someone owns it.
- The same settings live under `W32Time\Parameters` (`NtpServer` and `Type`), and Group Policy writes its copy under `HKLM\SOFTWARE\Policies\Microsoft\W32Time\Parameters`. A domain member switched from `NT5DS` (sync from the domain hierarchy) to `NTP` with a public peer has left the domain's time chain.
- On the PDC emulator, an upstream change moves the whole domain, since every member follows the hierarchy. Check the `MaxPosPhaseCorrection` and `MaxNegPhaseCorrection` values there as well, as they cap how far one sync can move the clock, and a widened cap is a setup step for a large jump.
- On Linux, watch writes to `/etc/chrony.conf`, `/etc/chrony/chrony.conf`, `/etc/ntp.conf` and `/etc/systemd/timesyncd.conf`, and run `chronyc sources` on a suspect host to see the live peer. The rule below needs an EDR (endpoint detection and response) file sensor that reports changes to existing files. Sysmon for Linux [reports new files only](https://detection.studio/docs/sources/linux-macos#linux-file-creation), so it misses an in-place edit of any of these. Put an auditd `-p wa` watch on them instead.

```sigma live focus="5-12"
title: Time sync configuration changed on Linux
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename:
      - '/etc/chrony.conf'
      - '/etc/chrony/chrony.conf'
      - '/etc/ntp.conf'
      - '/etc/ntpsec/ntp.conf'
      - '/etc/systemd/timesyncd.conf'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A shell user rewrites the chrony peer list", "Image": "/usr/bin/vim.basic", "TargetFilename": "/etc/chrony/chrony.conf"},
  {"_expect": false, "_note": "A drop-in under the sources directory, which this rule misses", "Image": "/usr/bin/tee", "TargetFilename": "/etc/chrony/sources.d/rogue.sources"}
]
```

Chrony also reads drop-in files. Extend the list to `/etc/chrony/sources.d/` and `/etc/chrony/conf.d/` with `startswith` once you know which your distributions use. Put your Ansible or Puppet agent in a filter file instead of the rule.

A server sending UDP 123 to the internet is either misconfigured or repointed, unless it's the PDC emulator or your appliance or cloud time service. Both deserve a ticket. This check needs no endpoint telemetry at all. Keep the approved time sources in a filter file next to the rule, matched with [`cidr`](https://detection.studio/docs/deeper/egress#the-cidr-modifier).

## Timeroasting the same service

Timeroasting collects crackable password material for every computer account from a domain controller. It needs no authentication. Domain controllers answer MS-SNTP requests with a MAC derived from the requesting computer account's password. Tom Tervoort's research at Secura showed that anyone on the network can collect those and crack the weak ones offline, which hits old pre-created computer accounts hardest. The traffic is plain NTP to a domain controller, so the tell is volume: one source asking a DC for many relative IDs (RIDs) in a short burst. If your network sensor parses NTP, hunt for a single client sending hundreds of MS-SNTP requests to a DC. Ordinary Windows clients don't produce that pattern.

## Prevention and testing

Set the time service from Group Policy. The policy values then overwrite a peer set on one host. Let servers send UDP 123 only to your own time sources.

The registry rule should alert on `DllName` when this [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) registers `C:\Users\Public\AtomicTest.dll` as a new time provider. The test also restarts the service.

```powershell
$guid = 'df1efab7-bc6d-4b88-8be9-91f55ae017aa'
Invoke-AtomicTest T1547.003 -TestGuids $guid
Invoke-AtomicTest T1547.003 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Create a new time provider](https://detection.studio/labs/replay?test=T1547.003-1) | 8, up to high |
| [Edit an existing time provider](https://detection.studio/labs/replay?test=T1547.003-2) | 8, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [New TimeProviders Registered With Uncommon DLL Name](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_timeproviders_dllname.yml) | SigmaHQ/sigma | The `DllName` rule this page's fix follows, excluding the stock DLLs by exact registry data |
| [Unauthorized System Time Modification](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_time_modification.yml) | SigmaHQ/sigma | Event 4616 from any process other than the Windows Time service, for a clock moved directly |
| [Use of W32tm as Timer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_w32tm.yml) | SigmaHQ/sigma | `w32tm /stripchart` used as a sleep or to query a remote host's clock |
| [Discovery of a System Time](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_remote_time_discovery.yml) | SigmaHQ/sigma | `net time` and `w32tm /tz` reconnaissance, a low-level hunting signal before a time change |

## References

- [ATT&CK: T1547.003 Time Providers](https://attack.mitre.org/techniques/T1547/003)
- [Atomic Red Team: T1547.003 tests](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.003/T1547.003.md)
- [Elastic: Potential Persistence via Time Provider Modification](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/persistence_time_provider_mod)
- [Rapid7: Metasploit time provider persistence module](https://www.rapid7.com/db/modules/exploit/windows/persistence/time_provider/)
- [Scott Lundgren: w32time time provider research](https://github.com/scottlundgren/w32time)
- [Microsoft: Configure the Windows Time service against a large time offset](https://support.microsoft.com/en-us/kb/884776)
- [Secura: Timeroasting, Trustroasting and Computer Spraying](https://www.secura.com/uploads/whitepapers/Secura-WP-Timeroasting-v3.pdf)
- [Huntress: Detecting Timeroasting the Hard Way](https://www.huntress.com/blog/detecting-timeroasting)
