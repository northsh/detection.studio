# Log tampering

> Catch cleared logs and disabled auditing on Windows, Linux and macOS, from the command line and from the logs themselves.

Source: https://detection.studio/docs/deeper/log-tampering

> [!TIP] Page summary
> - Page on Windows events 1102 and 104. They fire whatever tool called the clearing API.
> - On Linux, alert on auditd `CONFIG_CHANGE` records and on journald reporting a deleted journal, then lock the audit rules with `-e 2`.
> - On macOS, alert on `log erase` and on file deletion under `/var/log`, `/var/audit` and `/var/db/diagnostics`.
> - Ship all three off the host as they are written, because a local copy goes with the wipe.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) | An account clears the Security log on this computer, by any tool | Written whatever the audit policy says |
| [System 104](https://detection.studio/docs/sources/windows-channels#system-104-log-cleared) | Someone clears an event log, and the event names the cleared log and the account | Written by default |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy). 4688 has no `OriginalFileName`. |
| [auditd records](https://detection.studio/docs/sources/linux-macos#auditd-records) | A syscall matches a loaded audit rule, or the kernel, systemd, sshd or auditd reports an event of its own | auditd, with no audit rule needed |
| [Linux system log](https://detection.studio/docs/sources/linux-macos#linux-system-log) | A daemon, the kernel or a command such as `logger` sends a message to syslog or the systemd journal | rsyslog or journald, [forwarded over syslog](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances) |
| [Linux process creation](https://detection.studio/docs/sources/linux-macos#linux-process-creation) | A process calls `execve` or `execveat` successfully and starts running another program | Sysmon for Linux event 1, auditd `execve` rules, or an EDR sensor |
| [macOS process creation](https://detection.studio/docs/sources/linux-macos#macos-process-creation) | A Mac process starts a program through `execve` or `posix_spawn` while a sensor subscribes to Endpoint Security exec events | An EDR sensor that reads Apple's Endpoint Security events |

## Evidence per platform

If a host stops sending events, check whether the operating system recorded a change to auditing or a log clear. Windows, auditd and journald leave records of their own. On macOS you have only the command. Look early in an intrusion for changes that disable auditing and later for attempts to clear logs.

| Platform | Log stores | Record of the clear | ATT&CK |
| --- | --- | --- | --- |
| [Windows](#windows-event-logs) | `.evtx` channels | Security 1102, System 104, Security 4719 for audit policy | T1685.005, T1685.001 |
| [Linux](#linux-journal-syslog-and-auditd) | systemd journal, rsyslog text files, `audit.log` | auditd `CONFIG_CHANGE` and `DAEMON_END`, journald's own messages | T1685.006, T1685.004 |
| [macOS](#macos-unified-log) | Unified log, `/var/log` text files, `/var/audit` | Process creation from an endpoint detection and response (EDR) sensor | T1685.006 |

## Windows event logs

### Clearing commands and their events

| Action | Command | Evidence |
| --- | --- | --- |
| Clear a log | `wevtutil cl Security`, `wevtutil clear-log System` | Process creation, then 1102 or 104 |
| Clear or delete with PowerShell | `Clear-EventLog -LogName Security`, `Remove-EventLog` | Process creation or script block, then 1102 or 104 |
| Stop auditing | `auditpol /set /subcategory:"Logon" /success:disable`, `auditpol /clear /y` | Process creation, Security event 4719 |

Windows records its own clearing, with event 1102 for the Security log and event 104 for any other log. The 1102 goes into the fresh, empty Security log. The 104 goes into the System log, with the cleared log's name in `Channel`. Both come from the `Microsoft-Windows-Eventlog` provider, and SigmaHQ covers them in [Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml) and [Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml) rules.

<Screenshot src="https://detection.studio/images/docs/log-tampering/event-1102.png" alt="Event Viewer showing a Security log with one event, 1102 The audit log was cleared, with the subject account CONTOSO\adm_jdoe on ws01.contoso.com" caption="After a clear, the Security log holds one event, the 1102 (1), and its Subject names the account that ran the clear (2). Event Viewer shows the source as Eventlog, while the XML and your SIEM carry Microsoft-Windows-Eventlog in Provider_Name." />

### The cleared-log events

Deploy the 1102 and 104 rules first. They don't depend on a command line, so they also catch an attacker who calls the clearing API from their own binary.

```sigma live focus="6-9"
title: Security event log cleared
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
    Provider_Name: Microsoft-Windows-Eventlog
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the Security log after dumping credentials", "EventID": 1102, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "Security", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "Provider_Name": "Microsoft-Windows-Security-Auditing", "Channel": "Security", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "An administrator changes the audit policy for logon events", "EventID": 4719, "Provider_Name": "Microsoft-Windows-Security-Auditing", "Channel": "Security", "Computer": "ws01.contoso.com"}
]
```

```sigma live focus="6-9"
title: Event log cleared
logsource:
  product: windows
  service: system
detection:
  selection:
    EventID: 104
    Provider_Name: Microsoft-Windows-Eventlog
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the PowerShell operational log", "EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "Microsoft-Windows-PowerShell/Operational", "Computer": "ws01.contoso.com"},
  {"_expect": true, "_note": "An attacker clears the System log", "EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "System", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "The service control manager reports a service start", "EventID": 7036, "Provider_Name": "Service Control Manager", "Channel": "System", "Computer": "ws01.contoso.com"}
]
```

Check which other rules you deploy before you copy SigmaHQ's channel exclusion for event 104. It skips Security, System, PowerShell and Sysmon because a separate SigmaHQ rule covers them. If you run only the two rules above, leave that exclusion out.

Windows writes each event after the clear finishes. That means the clear itself can't erase the record you're forwarding.

### Clearing from the command line

The cleared-log events only help where you forward the log. Add a process rule for hosts that don't ship their System log, and for `auditpol`, which clears nothing. The rule below is a simplified [Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml) plus [Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml).

```sigma live exercise focus="6-8"
title: Event log cleared or audit policy disabled
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil:
    Image|endswith: '\wevtutil.exe'
    CommandLine|contains: 'clear-log'
  selection_powershell:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  selection_auditpol:
    Image|endswith: '\auditpol.exe'
    CommandLine|contains:
      - 'disable'
      - 'clear'
      - 'remove'
      - 'restore'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the System log with the long wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe clear-log System"},
  {"_expect": true, "_note": "An attacker clears the Security log with the short wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe cl Security"},
  {"_expect": true, "_note": "An attacker clears two logs with a PowerShell cmdlet", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"Clear-EventLog -LogName Security,System\""},
  {"_expect": true, "_note": "An attacker turns off success and failure auditing for logons", "Image": "C:\\Windows\\System32\\auditpol.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "auditpol.exe /set /subcategory:\"Logon\" /success:disable /failure:disable"},
  {"_expect": false, "_note": "An administrator reads the last five Security events", "Image": "C:\\Windows\\System32\\wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe qe Security /c:5 /f:text"}
]
```

The long verb alerts, but the short one gets through. Before reading on, try to fix `selection_wevtutil` so that `wevtutil cl` matches and `wevtutil qe` still does not.

### Short verbs and renamed copies

> [!SUCCESS]- Show the answer
> `wevtutil` accepts every verb in both a long and a short form, so the fixed rule lists `' cl '` as well, with a space on each side the way SigmaHQ writes it. The spaces keep it from matching inside a log name or a path that happens to contain `cl`, and the fix also picks up `OriginalFileName`, so a [renamed copy](https://detection.studio/docs/deeper/renamed) of `wevtutil.exe` still counts.
>
> The filter keys on the full parent path of Contoso's image build tool, which wipes every log before it seals a golden image. The last test event is an attacker who pastes that path into their own command line.

```sigma live focus="7-13"
title: Event log cleared or audit policy disabled
id: 9d3e5b17-4a2c-4f86-b0e1-2c7a6f8d4e51
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil_img:
    - Image|endswith: '\wevtutil.exe'
    - OriginalFileName: 'wevtutil.exe'
  selection_wevtutil_cli:
    CommandLine|contains:
      - 'clear-log '
      - ' cl '
  selection_powershell:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  selection_auditpol:
    Image|endswith: '\auditpol.exe'
    CommandLine|contains:
      - 'disable'
      - 'clear'
      - 'remove'
      - 'restore'
  condition: all of selection_wevtutil_* or selection_powershell or selection_auditpol
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker clears the System log with the long wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe clear-log System"},
  {"_expect": true, "_note": "An attacker clears the Security log with the short wevtutil verb", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe cl Security"},
  {"_expect": true, "_note": "An attacker clears two logs with a PowerShell cmdlet", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "powershell.exe -c \"Clear-EventLog -LogName Security,System\""},
  {"_expect": true, "_note": "An attacker turns off success and failure auditing for logons", "Image": "C:\\Windows\\System32\\auditpol.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "auditpol.exe /set /subcategory:\"Logon\" /success:disable /failure:disable"},
  {"_expect": false, "_note": "An administrator reads the last five Security events", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe qe Security /c:5 /f:text"},
  {"_expect": false, "_note": "The Contoso image build clears the Application log before sealing a golden image", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Program Files\\Contoso\\ImageBuild\\seal.exe", "CommandLine": "wevtutil.exe cl Application"},
  {"_expect": true, "_note": "An attacker names the image build tool in the command line as a decoy", "Image": "C:\\Windows\\System32\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "wevtutil.exe cl Security /bu:\"C:\\Program Files\\Contoso\\ImageBuild\\seal.exe\""}
]
```
```yaml filter focus="8-9"
title: Contoso image build clears logs
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9d3e5b17-4a2c-4f86-b0e1-2c7a6f8d4e51 # Event log cleared or audit policy disabled
  selection:
    ParentImage: 'C:\Program Files\Contoso\ImageBuild\seal.exe'
  condition: not selection
```

Keep the image build filter away from the 1102 and 104 rules, since a cleared log on a production host needs a person to explain it. On the process rule it compares the full parent path, and writing to that path needs administrator rights.

### Quieter ways to stop logging

[Phant0m](https://github.com/hlldz/Phant0m) stops logging by killing the Event Log service's threads inside `svchost.exe` while the service keeps running. It finds them by the service tag in each thread's thread environment block (TEB) or by their use of `wevtsvc.dll`. The service still looks healthy, nothing writes 1102, 104 or the 1100 shutdown event, and the host goes quiet. Sysmon event 10 can catch the tool itself, where SigmaHQ's [Suspicious Svchost Process Access](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_svchost_susp_access_request.yml) looks for full access to `svchost.exe` from a call trace with `UNKNOWN` frames. Catch the result with a [silent hosts](https://detection.studio/docs/deeper/silent-hosts) rule, since that one fires whatever stopped the logging.

Three configuration changes cut logging without clearing anything, and the process rule above misses all of them. `wevtutil sl Security /e:false` turns a channel off, and `wevtutil sl Security /ms:` with a small size makes new events overwrite old ones. A `MiniNt` key under `HKLM\SYSTEM\CurrentControlSet\Control` stops the Event Log service writing events after the next reboot. The process rule only looks for `cl` and `clear-log`. SigmaHQ's registry rule for the channel `Enabled` value excludes `wevtutil.exe` to keep manifest installs quiet, so add mdecrevoisier's command-line rule for `sl` from the table below.

## Linux journal, syslog and auditd

A Linux server usually keeps three separate logs, and clearing one leaves the other two alone. systemd's journal is a set of binary files under `/var/log/journal`. rsyslog writes text files such as `/var/log/auth.log` on Debian and `/var/log/secure` on Red Hat. auditd writes `/var/log/audit/audit.log`. ATT&CK lists [Salt Typhoon](https://attack.mitre.org/groups/G1045/) clearing `auth.log`, `lastlog`, `wtmp` and `btmp`, which would have left the journal and the audit log in place.

### auditd configuration changes

The kernel writes a `CONFIG_CHANGE` record when `auditctl -D` deletes the audit rules or `auditctl -e 0` switches auditing off. You get one for each deleted rule, with `auid` naming the login user even after `sudo`. Stopping the daemon writes `DAEMON_END`.

```sigma live focus="6-14"
title: Linux audit rules removed or auditing disabled
id: 5b8e2f60-93d7-4c1a-8e45-d07a6c3f1b92
logsource:
  product: linux
  service: auditd
detection:
  selection_rules:
    type: 'CONFIG_CHANGE'
    op: 'remove_rule'
  selection_off:
    type: 'CONFIG_CHANGE'
    audit_enabled: 0
  selection_stopped:
    type: 'DAEMON_END'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker runs auditctl -D, and the SSH key watch goes with the rest", "type": "CONFIG_CHANGE", "auid": "1003", "ses": "41", "op": "remove_rule", "key": "ssh_keys", "list": "4", "res": "1", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs auditctl -e 0", "type": "CONFIG_CHANGE", "auid": "1003", "ses": "41", "op": "set", "audit_enabled": 0, "old": "1", "res": "1", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The same auditctl -D on a host locked with -e 2, refused by the kernel", "type": "CONFIG_CHANGE", "auid": "1003", "ses": "41", "op": "remove_rule", "audit_enabled": 2, "res": "0", "host": "db01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs service auditd stop", "type": "DAEMON_END", "op": "terminate", "auid": "1003", "res": "success", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "An administrator adds a watch", "type": "CONFIG_CHANGE", "auid": "1001", "ses": "12", "op": "add_rule", "key": "sshd_config", "list": "4", "res": "1", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "Puppet reloads the audit rules, starting with -D", "type": "CONFIG_CHANGE", "auid": "4294967295", "ses": "4294967295", "op": "remove_rule", "key": "ssh_keys", "list": "4", "res": "1", "host": "web01.contoso.com", "change_id": "CHG-20418"}
]
```
```yaml filter focus="8-11"
title: Puppet audit rule reloads
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 5b8e2f60-93d7-4c1a-8e45-d07a6c3f1b92 # Linux audit rules removed or auditing disabled
  selection:
    type: 'CONFIG_CHANGE'
    auid: '4294967295'
    change_id|startswith: 'CHG-'
  condition: not selection
```

Most rule files open with `-D`, so every reload looks like an attacker flushing the rules. The obvious filter is `auid=4294967295`, the unset value a daemon like Puppet carries. A web shell carries it too, because systemd started the web server without a login. So the filter also needs `change_id`, a field your ingest pipeline adds while a Puppet run is open on that host.

Ending the rule file with `-e 2` locks the configuration until the next reboot. The kernel then refuses the change and still logs the attempt with `res=0`, which is the third test event. Reboots write `DAEMON_END` as well, so join that selection to your maintenance calendar if it gets loud, and leave `kill -9` on the daemon to a [silent hosts](https://detection.studio/docs/deeper/silent-hosts) rule because it writes nothing.

### Journal rotation and deletion

A journal wipe has to rotate before it vacuums, as in `journalctl --rotate --vacuum-time=1s`. Vacuuming only touches archived files, so without `--rotate` the active file is untouched. Atomic Red Team's test runs `journalctl --vacuum-time=0`, and zero means no limit. On systemd 255 it deletes nothing, so test your rule with the two-part command instead.

journald reports both wipes in the new journal it opens afterwards:

| Command | journald's message (systemd 255) |
| --- | --- |
| `journalctl --rotate --vacuum-time=1s` | `Received client request to rotate journal, rotating.` |
| `rm -rf /var/log/journal/*` | `/var/log/journal/<machine-id>/system.journal: Journal file has been deleted, rotating.` |

```sigma live focus="6-9"
title: systemd journal deleted or rotated by hand
logsource:
  product: linux
  service: syslog
detection:
  keywords:
    - 'Journal file has been deleted, rotating'
    - 'request to rotate journal, rotating'
  condition: keywords
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker removes the journal files with rm", "host": "web01.contoso.com", "program": "systemd-journald", "message": "/var/log/journal/4f1c2d7ab0e94c6f8d3a5e6b7c809112/system.journal: Journal file has been deleted, rotating."},
  {"_expect": true, "_note": "An attacker rotates the journal and vacuums the archive", "host": "web01.contoso.com", "program": "systemd-journald", "message": "Received client request to rotate journal, rotating."},
  {"_expect": false, "_note": "journald trims its own archive at startup", "host": "web01.contoso.com", "program": "systemd-journald", "message": "Vacuuming done, freed 0B of archived journals from /var/log/journal/4f1c2d7ab0e94c6f8d3a5e6b7c809112."}
]
```

journald notices the missing file when it writes its next entry, at most five seconds after its last check. It keeps running and logs nothing about the vacuum itself, because `journalctl` does the deleting and prints the result to the attacker's terminal.

### Text logs under `/var/log`

SigmaHQ's syslog rule matches `/var/log/syslog`, a file Red Hat hosts don't have. This version covers both families and the binary login records.

```sigma live focus="7-32"
title: Linux log files deleted or journal vacuumed
id: c3a91d74-6e0b-4f25-b8d2-71f5e94a0c68
logsource:
  product: linux
  category: process_creation
detection:
  selection_file_tool:
    Image|endswith:
      - '/rm'
      - '/unlink'
      - '/shred'
      - '/truncate'
  selection_file_path:
    - CommandLine|contains:
        - '/var/log/journal'
        - '/var/log/audit'
        - '/var/log/syslog'
        - '/var/log/messages'
        - '/var/log/auth.log'
        - '/var/log/secure'
        - '/var/log/wtmp'
        - '/var/log/btmp'
        - '/var/log/lastlog'
    - CommandLine|endswith:
        - ' /var/log'
        - ' /var/log/'
  selection_journal:
    Image|endswith: '/journalctl'
    CommandLine|contains: '--vacuum-'
  condition: all of selection_file_* or selection_journal
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker empties the login record on a Debian host", "Image": "/usr/bin/truncate", "ParentImage": "/usr/bin/bash", "CommandLine": "truncate -s 0 /var/log/auth.log", "User": "root"},
  {"_expect": true, "_note": "An attacker shreds the same record on a Red Hat host", "Image": "/usr/bin/shred", "ParentImage": "/usr/bin/bash", "CommandLine": "shred -u /var/log/secure /var/log/wtmp", "User": "root"},
  {"_expect": true, "_note": "An attacker deletes the whole directory", "Image": "/usr/bin/rm", "ParentImage": "/usr/bin/bash", "CommandLine": "rm -rf /var/log", "User": "root"},
  {"_expect": true, "_note": "An attacker wipes the journal", "Image": "/usr/bin/journalctl", "ParentImage": "/usr/bin/bash", "CommandLine": "journalctl --rotate --vacuum-time=1s", "User": "root"},
  {"_expect": false, "_note": "The Contoso disk cleanup job trims the journal to 2 GB", "Image": "/usr/bin/journalctl", "ParentImage": "/usr/bin/bash", "CommandLine": "journalctl --vacuum-size=2G", "User": "root"},
  {"_expect": false, "_note": "A package upgrade removes an old application log", "Image": "/usr/bin/rm", "ParentImage": "/usr/bin/dash", "CommandLine": "rm -f /var/log/nginx/access.log.14.gz", "User": "root"}
]
```
```yaml filter focus="8-9"
title: Contoso journal trimming
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - c3a91d74-6e0b-4f25-b8d2-71f5e94a0c68 # Linux log files deleted or journal vacuumed
  selection:
    CommandLine: 'journalctl --vacuum-size=2G'
  condition: not selection
```

The filter matches the whole command line and nothing about the job that runs it. An attacker who types the same command keeps 2 GB of journal, so it gains them little.

A shell redirect gets past this rule. In `cat /dev/null > /var/log/auth.log` the shell opens and empties the file itself, and the process event for `cat` shows only `cat /dev/null`. auditd does see the file being opened, so watch the text logs with a key, then alert on that key for any `exe` other than `rsyslogd` and `logrotate`, as the [SSH key](https://detection.studio/docs/deeper/ssh-keys) page does for `authorized_keys`:

```bash
# /etc/audit/rules.d/log-files.rules
-w /var/log/auth.log -p wa -k log_files
-w /var/log/secure -p wa -k log_files
```

## macOS unified log

`log erase --all`, run as root with Apple's own `/usr/bin/log`, empties the macOS unified log in one step. That log is stored under `/var/db/diagnostics` and `/var/db/uuidtext`. Older text logs stay in `/var/log`, and audit trails in `/var/audit`.

SigmaHQ's macOS rule looks for `rm`, `unlink` and `shred` under `/var/log`, and misses both `log erase` and a delete in `/var/db/diagnostics`. The rule below adds both.

```sigma live focus="6-23"
title: macOS unified log or log files erased
logsource:
  product: macos
  category: process_creation
detection:
  selection_unified:
    Image|endswith: '/log'
    CommandLine|contains: ' erase'
  selection_file_tool:
    Image|endswith:
      - '/rm'
      - '/srm'
      - '/unlink'
      - '/shred'
      - '/truncate'
  selection_file_path:
    CommandLine|contains:
      - '/var/log'
      - '/var/audit'
      - '/var/db/diagnostics'
      - '/var/db/uuidtext'
  condition: selection_unified or all of selection_file_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker erases the unified log", "Image": "/usr/bin/log", "ParentImage": "/bin/zsh", "CommandLine": "log erase --all", "User": "root"},
  {"_expect": true, "_note": "An attacker deletes the unified log's files by their real path", "Image": "/bin/rm", "ParentImage": "/bin/zsh", "CommandLine": "rm -rf /private/var/db/diagnostics/Persist", "User": "root"},
  {"_expect": true, "_note": "An attacker empties the legacy system log", "Image": "/usr/bin/truncate", "ParentImage": "/bin/zsh", "CommandLine": "truncate -s 0 /var/log/system.log", "User": "root"},
  {"_expect": false, "_note": "A developer reads the last hour of the unified log", "Image": "/usr/bin/log", "ParentImage": "/bin/zsh", "CommandLine": "log show --last 1h --predicate 'process == \"sshd\"'", "User": "jdoe"},
  {"_expect": false, "_note": "A developer deletes a build folder", "Image": "/bin/rm", "ParentImage": "/bin/zsh", "CommandLine": "rm -rf /Users/jdoe/src/app/build", "User": "jdoe"}
]
```

Device management is the main source of noise, as Elastic says Apple's `newsyslog`, `logd` and `auditd` rotate these stores without launching any of the listed tools. Scripts pushed by Jamf or Kandji run through a shell, so the parent is `/bin/sh`. Filter on the script's exact command line.

Paths under `/private/var` match too, because `/var` is a link to it and the rule uses `contains`. A redirect such as `echo '' > /var/log/system.log` hides from this rule for the same reason it does on Linux.

## Prevention and testing

An administrator can clear any local log, so the copy that counts is the one in your SIEM. Forward events as they happen instead of in batches, and limit who holds the "Manage auditing and security log" right on servers.

The commands below set off the rules without destroying evidence. On Windows, clear a log you don't use. The process rule should alert on `cl`, and event 104 should follow in the System log.

```powershell
wevtutil cl 'Microsoft-Windows-IKE/Operational'
```

On Linux, the first two lines remove a harmless audit rule, the third rotates the journal without deleting it, and the last deletes a file that doesn't exist. They cover the audit, journal and process rules in turn. On a host locked with `-e 2` the `auditctl` lines fail, as they should.

```bash
sudo auditctl -w /tmp/sigma-test -p w -k sigma_test
sudo auditctl -W /tmp/sigma-test -p w -k sigma_test
sudo journalctl --rotate
rm -f /var/log/messages.sigma-test
```

The same `rm` tests the macOS rule. Test event 1102 only on a disposable machine, since it takes clearing the Security log.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Delete System Logs Using Clear-EventLog](https://detection.studio/labs/replay?test=T1685.005-2) | 1, up to medium |
| [Kill Event Log Service Threads](https://detection.studio/labs/replay?test=T1685.001-3) | 1, up to medium |
| [Disable auditd using auditctl](https://detection.studio/labs/replay?test=T1685.004-2), 0:04 video | 1, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Suspicious Svchost Process Access](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_svchost_susp_access_request.yml) | SigmaHQ/sigma | Phant0m-style thread killing in the Event Log service's `svchost.exe` |
| [Important Windows Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_susp_eventlog_cleared.yml) | SigmaHQ/sigma | Event 104 limited to the core channels, quieter than the generic 104 rule |
| [Important Windows Event Auditing Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_disable_event_auditing_critical.yml) | SigmaHQ/sigma | Event 4719 removing auditing for subcategories such as Process Creation and Logon |
| [Event log deactivation or size reduction (command)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-event%20log%20disabled%20or%20size%20reduced%20(command).yaml) | mdecrevoisier/SIGMA-detection-rules | `wevtutil sl` with `/e:false` or `/ms:`, keyed on the 4688 `NewProcessName` field, experimental |
| [Disable Windows Event Logging Via Registry](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_disable_winevt_logging.yml) | SigmaHQ/sigma | A channel's `Enabled` value set to 0 under `WINEVT\Channels` |
| [Disable Security Events Logging Adding Reg Key MiniNt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_event/registry_event_disable_security_events_logging_adding_reg_key_minint.yml) | SigmaHQ/sigma | The `MiniNt` key that stops event logging after a reboot |
| [Potential EventLog File Location Tampering](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_evtx_file_key_tamper.yml) | SigmaHQ/sigma | A channel's `File` value pointed away from the default `.evtx` path |
| [Failed Event Log Clear Via WMI NTEventLogFile ClearEventLog](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/wmi/win_wmi_activity_nteventlogfile_cleareventlog.yml) | SigmaHQ/sigma | A failed clear through the WMI class, logged as event 5858 only when the call errors |
| [Audit Rules Deleted Via Auditctl](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_auditctl_clear_rules.yml) | SigmaHQ/sigma | `auditctl -D` in process creation, for Linux hosts with an EDR sensor and no auditd |
| [Syslog Clearing or Removal Via System Utilities](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_clear_syslog.yml) | SigmaHQ/sigma | `rm`, `mv`, `ln`, `truncate` and redirects on `/var/log/syslog`, and `journalctl` rotation |
| [Linux Logs Clearing Attempts](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_clear_logs.yml) | SigmaHQ/sigma | `rm`, `shred` and `unlink` anywhere under `/var/log`, medium |
| [Clear or Disable Kernel Ring Buffer Logs via Syslog Syscall](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/auditd/syscall/lnx_auditd_clean_disable_dmesg_logs_via_syslog.yml) | SigmaHQ/sigma | `dmesg -C` and its syscall, with the auditd rules it needs |
| [Clear Mac System Logs](https://github.com/SigmaHQ/sigma/blob/master/rules/macos/process_creation/proc_creation_macos_clear_system_logs.yml) | SigmaHQ/sigma | `rm`, `unlink` and `shred` under `/var/log` and a user's `Library/Logs` |

## References

- [SigmaHQ: Suspicious Eventlog Clearing or Configuration Change Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml)
- [SigmaHQ: Audit Policy Tampering Via Auditpol](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.yml)
- [SigmaHQ: Security Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml)
- [SigmaHQ: Eventlog Cleared](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1685.005: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
- [ATT&CK T1685.006: Clear Linux or Mac System Logs](https://attack.mitre.org/techniques/T1685/006/)
- [ATT&CK T1685.004: Disable or Modify Linux Audit System Log](https://attack.mitre.org/techniques/T1685/004/)
- [Atomic Red Team: T1685.006](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1685.006/T1685.006.md)
- [Linux kernel: audit configuration change records](https://github.com/torvalds/linux/blob/master/kernel/audit.c)
- [linux-audit: auditctl manual page](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8)
- [systemd: journalctl manual page](https://github.com/systemd/systemd/blob/main/man/journalctl.xml)
- [Elastic: macOS System Log Deletion or Truncation](https://github.com/elastic/detection-rules/blob/main/rules/macos/defense_evasion_system_log_deletion_or_truncation.toml)
- [LOOBins: log](https://github.com/infosecB/LOOBins/blob/main/LOOBins/log.yml)
- [Phant0m: Windows Event Log Killer](https://github.com/hlldz/Phant0m)
- [ired.team: Disabling Windows Event Logs by suspending EventLog service threads](https://ired.team/offensive-security/defense-evasion/disabling-windows-event-logs-by-suspending-eventlog-service-threads)
