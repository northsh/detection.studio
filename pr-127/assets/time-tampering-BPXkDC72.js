var e=`---
icon: clock
title: Time tampering
description: Catch an attacker who winds the system clock back so their events land outside every search window.
badges: ["4616", "T1070.006", "filters"]
attack: ["T1070.006"]
---

> [!TIP] Do this
> 1. Alert on Security event 4616 from any process other than the Windows Time service, and exclude your hypervisor's guest tools in a [filter file](/docs/pipelines/filters).
> 2. Add a process rule for \`Set-Date\`, \`cmd /c date\`, \`cmd /c time\` and \`net time /set\`.
> 3. In the SIEM, alert when a server's events arrive more than an hour after their own timestamp. This catches a clock change made by any tool or API.

## Event time and search windows

Winding the clock back is a cheap way to hide from scheduled searches. An attacker sets the clock back a day, dumps credentials and installs a service, then sets it forward again, and Windows stamps every event in between with the false time. The Splunk forwarder or Elastic Agent sends them straight away, so they arrive on time but carry yesterday's timestamp, and the table shows what that does to a rule that runs every 15 minutes.

| Real time | Host clock | What happens | Event time |
| --- | --- | --- | --- |
| 10:00 | 10:00 | \`Set-Date -Adjust -24:00:00\` | 10:00 today |
| 10:01 | 10:01 yesterday | Credential dump, service install | 10:01 yesterday |
| 10:06 | 10:06 yesterday | \`Set-Date -Adjust 24:00:00\` | 10:06 yesterday or today |
| 10:15 | 10:15 | Scheduled search over the last 15 minutes of event time | None of the dump events |

No scheduled run ever searches yesterday morning again, so the dump doesn't alert, and when you build a timeline sorted by event time, you'll find it filed among last night's quiet hours. Splunk's [late events](/docs/late-events) problem has the same shape, and the [index-time window](/docs/splunk#search-by-index-time) that fixes it also brings these events back into scope.

## Security event 4616

The most direct evidence is event 4616, which records every change to the system time along with \`PreviousTime\`, \`NewTime\` and the process that made it. It needs the "Audit Security State Change" subcategory of the advanced audit policy, so check that it is on before you rely on it. The rule below follows SigmaHQ's [Unauthorized System Time Modification](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_time_modification.yml) and keeps its main exclusion inline. That exclusion is the Windows Time service, which runs in \`svchost.exe\` as LOCAL SERVICE (\`S-1-5-19\`).

\`\`\`sigma live targets="splunk,esql@ecs_windows" focus="8-12"
title: System time changed
id: 3b8f2d6e-91c4-4a7e-b5d2-6e0c1f9a7d43
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4616
  filter_main_w32time:
    ProcessName: 'C:\\Windows\\System32\\svchost.exe'
    SubjectUserSid: 'S-1-5-19'
  condition: selection and not filter_main_w32time
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker winds the clock back a day with Set-Date", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1104", "PreviousTime": "2026-12-18T10:00:02Z", "NewTime": "2026-12-17T10:00:02Z", "Computer": "srv01.contoso.com"},
  {"_expect": true, "_note": "The attacker sets the clock forward again", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1104", "PreviousTime": "2026-12-17T10:06:40Z", "NewTime": "2026-12-18T10:06:40Z", "Computer": "srv01.contoso.com"},
  {"_expect": false, "_note": "The Windows Time service corrects a small drift", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Windows\\\\System32\\\\svchost.exe", "SubjectUserSid": "S-1-5-19", "PreviousTime": "2026-12-18T09:00:00.412Z", "NewTime": "2026-12-18T09:00:00.398Z", "Computer": "srv01.contoso.com"},
  {"_expect": false, "_note": "VMware Tools syncs a guest clock after a resume", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Program Files\\\\VMware\\\\VMware Tools\\\\vmtoolsd.exe", "SubjectUserSid": "S-1-5-18", "PreviousTime": "2026-12-18T08:12:00Z", "NewTime": "2026-12-18T08:41:10Z", "Computer": "srv02.contoso.com"},
  {"_expect": true, "_note": "An attacker runs a tool named vmtoolsd.exe from a temp folder", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Users\\\\Public\\\\vmtoolsd.exe", "SubjectUserSid": "S-1-5-18", "PreviousTime": "2026-12-18T10:00:00Z", "NewTime": "2026-12-16T10:00:00Z", "Computer": "srv01.contoso.com"}
]
\`\`\`
\`\`\`yaml filter focus="8-13"
title: Hypervisor guest tools set the clock
logsource:
  product: windows
  service: security
filter:
  rules:
    - 3b8f2d6e-91c4-4a7e-b5d2-6e0c1f9a7d43 # System time changed
  selection:
    ProcessName:
      - 'C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe'
      - 'C:\\Program Files (x86)\\VMware\\VMware Tools\\vmtoolsd.exe'
      - 'C:\\Windows\\System32\\VBoxService.exe'
      - 'C:\\Windows\\System32\\oobe\\msoobe.exe'
  condition: not selection
\`\`\`

The filter carries SigmaHQ's optional exclusions as full paths, so the copy in \`C:\\Users\\Public\` still alerts. \`msoobe.exe\` sets the clock during Windows setup. SigmaHQ lists Hyper-V as a false positive without naming its binary, so read the 4616 events from a Hyper-V guest for the process name before adding it.

You'll want the rule to alert on the forward reset as well as the rollback. If the rollback's 4616 is stamped with the false time, a window over event time misses it like the other events, while the reset carries the real time and a \`PreviousTime\` hours or days behind.

## Clock commands in process creation

The 4616 rule tells you which process changed the clock. A process rule adds the command that did it, and it still works on hosts whose Security log isn't forwarded. SigmaHQ has no rule for these commands, so the rule below was written for this page.

\`\`\`sigma live exercise targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="6-12"
title: System clock set from the command line
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'Set-Date'
      - ' date '
      - ' time '
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker winds the clock back a day with PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Set-Date -Adjust -24:00:00\\""},
  {"_expect": true, "_note": "An attacker sets the date from cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "CommandLine": "cmd.exe /c date 12-01-2026"},
  {"_expect": true, "_note": "An attacker syncs the clock to a host they control", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "OriginalFileName": "net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "net time \\\\\\\\fs01.example.com /set /y"},
  {"_expect": false, "_note": "A logon script prints the date into its log", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c date /t"},
  {"_expect": false, "_note": "A backup script prints the time", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\run.exe", "CommandLine": "cmd.exe /c time /t"}
]
\`\`\`

Scripts print the date with \`date /t\` all day, and this rule alerts on every one. Before reading on, try to keep \`date /t\` and \`time /t\` quiet without losing \`net time /set\`.

## Excluding date /t

The cmd built-ins only set the clock when called without \`/t\`, so the fixed rule moves them into their own selection and excludes \`/t\` there. \`net time\` gets a separate selection that requires \`/set\`, so the \`/t\` exclusion can't reach it.

\`\`\`sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="8-20"
title: System clock set from the command line
logsource:
  product: windows
  category: process_creation
detection:
  selection_powershell:
    CommandLine|contains: 'Set-Date'
  selection_cmd_img:
    - Image|endswith: '\\cmd.exe'
    - OriginalFileName: 'Cmd.Exe'
  selection_cmd_cli:
    CommandLine|contains:
      - ' date '
      - ' time '
  filter_display:
    CommandLine|contains: '/t'
  selection_net:
    CommandLine|contains|all:
      - ' time '
      - '/set'
  condition: selection_powershell or (all of selection_cmd_* and not filter_display) or selection_net
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker winds the clock back a day with PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Set-Date -Adjust -24:00:00\\""},
  {"_expect": true, "_note": "An attacker sets the date from cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "CommandLine": "cmd.exe /c date 12-01-2026"},
  {"_expect": true, "_note": "An attacker syncs the clock to a host they control", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "OriginalFileName": "net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "net time \\\\\\\\fs01.example.com /set /y"},
  {"_expect": false, "_note": "A logon script prints the date into its log", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c date /t"},
  {"_expect": false, "_note": "A backup script prints the time", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\run.exe", "CommandLine": "cmd.exe /c time /t"}
]
\`\`\`

Two routes remain that a process rule can't see. Typing \`date\` at an open cmd prompt starts no new process, and a tool that calls \`SetSystemTime\` directly has no command line at all. The 4616 rule and the SIEM check below cover both.

## Index time against event time

The last check doesn't depend on Windows auditing at all. Every event carries the host's timestamp and the time the SIEM received it, and a host whose clock was wound back sends events that arrive minutes after they were written but carry a timestamp hours or days old. That gap shows up whatever changed the clock, on any operating system.

Sigma can't express a comparison between two timestamps, so the queries below are hand-written rather than converted. Each one reads the last 15 minutes by arrival time, so it also finds the events a window over event time misses.

\`\`\`spl [Hand-written: Splunk]
index=* earliest=-30d _index_earliest=-15m@m _index_latest=@m
| eval lag_minutes=round((_indextime-_time)/60)
| where lag_minutes > 60
| stats count min(_time) as oldest max(lag_minutes) as worst_lag by host, sourcetype
| convert ctime(oldest)
\`\`\`

\`\`\`esql [Hand-written: ES|QL]
FROM logs-*
| WHERE event.ingested >= NOW() - 15 minutes
| EVAL lag_minutes = DATE_DIFF("minute", @timestamp, event.ingested)
| WHERE lag_minutes > 60
| STATS events = COUNT(*), oldest = MIN(@timestamp), worst_lag = MAX(lag_minutes) BY host.name, event.dataset
\`\`\`

\`\`\`kusto [Hand-written: Sentinel]
SecurityEvent
| where ingestion_time() > ago(15m)
| extend lag = ingestion_time() - TimeGenerated
| where lag > 1h
| summarize events = count(), oldest = min(TimeGenerated), worst_lag = max(lag) by Computer
\`\`\`

## Lag threshold for servers

Ordinary lag looks the same as tampering in these queries. A laptop that spent the weekend off the VPN sends two days of events on Monday morning, and a forwarder restart replays its queue. [Measure lag per source](/docs/splunk#measure-lag) first, then set the threshold above the worst lag from healthy hosts.

One hour is a sensible start, on servers and domain controllers only. They stay connected, so an hour of lag there is either a broken forwarder or a wound-back clock, and both deserve a ticket. You can leave laptops out, or give them a separate rule at 72 hours. When it fires, look for a 4616 on the same host, which separates the two causes.

## Hunting tips

The 4616 rule trusts the Windows Time service, so an operator who points W32Time at an NTP server they control moves the clock through the one process you excluded. [NTP hijacking](/docs/deeper/ntp-hijacking#hunting-time-source-changes) covers the \`w32tm /config /manualpeerlist\` rule. In the excluded 4616 events, read a \`NewTime\` minus \`PreviousTime\` gap of more than a few seconds as a hunt lead.

Linux has no 4616, but auditd can record the same change. The community [auditd ruleset](https://github.com/Neo23x0/auditd/blob/master/audit.rules) watches the \`adjtimex\`, \`settimeofday\` and \`clock_settime\` syscalls under the key \`time\`, and \`/etc/localtime\` under \`localtime\`. Your NTP daemon calls \`adjtimex\` all day, so filter it by its account (\`chrony\`, \`ntp\` or \`systemd-timesync\`, which the ruleset's comments name) and alert on the rest.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Unauthorized System Time Modification](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_time_modification.yml) | SigmaHQ/sigma | Event 4616 from any process but the Windows Time service and VMware or VirtualBox guest tools, at low |
| [File Creation Date Changed to Another Year](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/file/file_change/file_change_win_date_changed_to_another_year.yml) | SigmaHQ/sigma | Sysmon event 2 moving a file's creation time out of the 2020s, the file-level form of T1070.006 |
| [Powershell Timestomp](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_timestomp.yml) | SigmaHQ/sigma | Script blocks that set \`CreationTime\`, \`LastWriteTime\` or \`LastAccessTime\` on a file |

## References

- [SigmaHQ: Unauthorized System Time Modification](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_time_modification.yml)
- [Microsoft: 4616 The system time was changed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [Microsoft: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [Microsoft: Windows Time service tools and settings](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings)
- [Neo23x0: auditd best practice rules](https://github.com/Neo23x0/auditd/blob/master/audit.rules)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [ATT&CK T1070.006: Timestomp](https://attack.mitre.org/techniques/T1070/006/)
`;export{e as default};
//# sourceMappingURL=time-tampering-BPXkDC72.js.map