---
icon: why
title: Blind spots in audit logs
description: Know the actions that leave no event, the events that name the wrong program, and the settings that drop events on the way.
---

A test can finish successfully and leave you with an empty list of matches. Before you change the rule, look in the machine's own logs for the action the test performed. You might find it under a different program name or discover that the system recorded only part of what happened.

Once you know what the machine recorded, you can follow the event through to the rule to see where you lost it.

Sometimes there's nothing to follow. The tables below include examples from Labs where the operating system wrote nothing at all, even though the test succeeded and you could see the effect of the action on the machine.

```mermaid [Three places to lose an attack]
flowchart TD
  A[Attacker's action] --> B[System writes an event]
  B --> C[Collector ships it]
  C --> D[Rule reads it]
  A -.-> E[No event written]
  B -.-> F[Wrong program named]
  C -.-> G[Lost or changed]
```

## Wrong program in the log

When a Windows service acts on a program's behalf, the log can name the service. A rule looking for the program that made the request will then miss the event.

<Flow title="A program started through WMI" :steps="[
  { label: 'powershell.exe', kind: 'process', sub: 'the attacker' },
  { label: 'WMI service', kind: 'service', sub: 'takes the request', via: 'asks', icon: 'microsoft' },
  { label: 'cmd.exe', kind: 'process', via: 'starts' },
  { label: 'Event 4688', kind: 'event', sub: 'parent: WmiPrvSE.exe', via: 'logged as', accent: true },
]" />

| The attacker | The log names |
| --- | --- |
| Starts a program through WMI | `WmiPrvSE.exe` as the parent |
| Adds a firewall rule with PowerShell | `WmiPrvSE.exe` |
| Downloads a file with BITS | `svchost.exe` for the connection |
| Writes a file over a network share | `System` |
| Makes Redis write a cron file | `redis-check-rdb`, as it is the same file as the server |
| Edits a file with `sed -i` | A file with a random name, and then a rename |

If the service name is all you have, look at what the service changed. A rule on the registry key it modified or the file it created can still pick up the activity when the original program is missing from the event.

<Cards>
<Card href="/docs/process-relationships">Parents that Windows gets wrong, and the fields that help.</Card>
<Card href="/docs/deeper/wmi-execution">Rules for programs started through WMI.</Card>
</Cards>

## No event at all

A different problem arises when the action takes place inside a program that's already running. Look down the last column for another source that can see the effect of the action.

| Action | Reason | Try instead |
| --- | --- | --- |
| `echo`, `>` and `history -c` on Linux | Built into the shell, so no program starts | [File watches](/docs/labs/auditd) |
| `copy` and `mkdir` in `cmd.exe` | Built into the shell | Sysmon event 11, for the new file |
| A line added to an existing file on Linux | Sysmon for Linux logs new files only | An auditd watch |
| A script that reads secrets in Python or Node | It all happens in one process | A read watch on the credential file |
| `CREATE ROLE` typed into `psql` | The text comes over standard input, not a command line | The database's own log |
| A script run by `wscript.exe` | Windows logs the file name, not the text | AMSI, through an endpoint sensor |
| A registry change, read from Security 4657 | Windows logs only keys with an audit entry | Sysmon event 13 |
| `nslookup` or DNS over HTTPS | They don't use Windows' own resolver | Network logs |

## Lost on the way

If the system can record the action but your search still comes back empty, compare the event on the machine with the copy your rule reads. Some of the settings below stop collection altogether. Others change how the evidence appears in the event.

| Setting or event | Effect |
| --- | --- |
| Old audit settings in a group policy | They replace the newer ones. Set `SCENoApplyLegacyAuditPolicy` |
| `auditpol` with English names on another language's Windows | The command fails. Use the GUIDs |
| An auditd rule for a missing folder | The rest of the file isn't loaded |
| A long PowerShell script | It is split over several events, so two words in different parts don't match together |
| auditd arguments with spaces | They arrive in hexadecimal until the collector decodes them |
| `kubectl exec` | Recent versions are logged as `get`. Rules that ask for `create` [miss it](/docs/deeper/kubernetes-exec) |

After each change, send a harmless event through each log and look for it using the fields your rule reads. [Logs to enable first](/docs/labs/log-order#check-that-it-arrives) walks through that check.
