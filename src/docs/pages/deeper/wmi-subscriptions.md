---
icon: hunt
title: WMI event subscriptions
description: Catch permanent WMI event subscriptions from Sysmon events 19 to 21, with an allowlist instead of a list of bad commands.
badges: ["wmi_event", "Sysmon 20", "T1546.003", "filters"]
attack: ["T1546.003"]
---

> [!TIP] Do this
> 1. Log Sysmon events 19, 20 and 21, and alert on every event 20 (a new consumer) at high severity.
> 2. Allow your own management software in a [filter file](/docs/pipelines/filters) by the creating account and the full consumer command.
> 3. Collect `Microsoft-Windows-WMI-Activity/Operational` event 5861 as well, for hosts where Sysmon is missing or its configuration skips WMI.

## Persistence inside the repository

A permanent WMI event subscription is three objects in the `root\subscription` namespace. An event filter is a WMI Query Language (WQL) query that says when to fire, an event consumer says what to run, and a binding joins the two. Once they're written, the WMI service runs the consumer as SYSTEM every time the query matches, and you'll find nothing in a Run key, the Startup folder or the task list. The trigger operators like best is a few minutes after boot, written as a query on `Win32_PerfFormattedData_PerfOS_System` where `SystemUpTime` passes a threshold.

Two consumer classes can run code. `CommandLineEventConsumer` starts a process as a child of `WmiPrvSE.exe`, and `ActiveScriptEventConsumer` runs VBScript or JScript inside `scrcons.exe`, so no script host process appears. The operator can create all three objects with `Set-WmiInstance` in PowerShell, by compiling a MOF file with `mofcomp.exe`, or remotely over DCOM from another host, and Sysmon logs the subscription on the target in each case.

| Sysmon event | Object | Fields |
| --- | --- | --- |
| 19 | Event filter | `Name`, `EventNamespace`, `Query` |
| 20 | Event consumer | `Name`, `Type` (`Command Line` or `Script`), `Destination` |
| 21 | Binding | `Consumer`, `Filter` |

Every subscription produces all three, so you can alert on event 20 alone. You get one alert per subscription, and event 20 holds the part that runs.

## Common rule failures

This rule is close to SigmaHQ's [Suspicious Scripting in a WMI Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_susp_scripting.yml), which looks for download cradles and encoded commands in the consumer.

```sigma live targets="splunk,esql@ecs_windows" focus="8-14"
title: WMI consumer runs a script host
logsource:
  product: windows
  category: wmi_event
detection:
  selection:
    EventID: 20
    Destination|contains:
      - 'powershell'
      - 'cmd.exe'
      - 'mshta'
      - 'rundll32'
      - ' -enc '
      - 'downloadstring'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An operator's consumer runs an encoded PowerShell command after each boot", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\adm-jsmith", "Name": "\"Updater\"", "Type": "Command Line", "Destination": "\"powershell.exe -nop -w hidden -enc SQBFAFgA\""},
  {"_expect": true, "_note": "An operator's consumer starts a payload dropped in ProgramData", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\adm-jsmith", "Name": "\"SysHealth\"", "Type": "Command Line", "Destination": "\"C:\\ProgramData\\SysHealth\\svc.exe\""},
  {"_expect": true, "_note": "An operator's VBScript consumer runs inside scrcons.exe and starts a payload", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\adm-jsmith", "Name": "\"Telemetry\"", "Type": "Script", "Destination": "\"Set s = CreateObject(\\\"WScript.Shell\\\") : s.Run \\\"C:\\\\Users\\\\Public\\\\p.exe\\\", 0\""},
  {"_expect": false, "_note": "The Contoso endpoint agent registers its health check", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "NT AUTHORITY\\SYSTEM", "Name": "\"ContosoHealth\"", "Type": "Command Line", "Destination": "\"C:\\Program Files\\Contoso\\Agent\\health.exe --wmi\""}
]
```

You'll see two of the three attacks get through, as neither names a script host. Before reading on, decide whether you would add `WScript.Shell` and `ProgramData` to the list or drop the list altogether.

## How to fix it

Your list will trail the fleet by one command. You'll rarely see new consumers on a managed fleet, since they come from a few agents and vendor drivers that install once, so the fixed rule alerts on every new consumer and your filter names the ones you trust. That is the same trade SigmaHQ makes in [WMI Event Subscription](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_event_subscription.yml), whose only false positive is vetted local use.

```sigma live targets="splunk,esql@ecs_windows" focus="7-9"
title: New WMI event consumer
id: 6f1b8e42-9d7c-4a35-b2e6-3c0a5d9f1e68
logsource:
  product: windows
  category: wmi_event
detection:
  selection:
    EventID: 20
    Operation: 'Created'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An operator's consumer runs an encoded PowerShell command after each boot", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\adm-jsmith", "Name": "\"Updater\"", "Type": "Command Line", "Destination": "\"powershell.exe -nop -w hidden -enc SQBFAFgA\""},
  {"_expect": true, "_note": "An operator's consumer starts a payload dropped in ProgramData", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\adm-jsmith", "Name": "\"SysHealth\"", "Type": "Command Line", "Destination": "\"C:\\ProgramData\\SysHealth\\svc.exe\""},
  {"_expect": true, "_note": "An operator's VBScript consumer runs inside scrcons.exe and starts a payload", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\adm-jsmith", "Name": "\"Telemetry\"", "Type": "Script", "Destination": "\"Set s = CreateObject(\\\"WScript.Shell\\\") : s.Run \\\"C:\\\\Users\\\\Public\\\\p.exe\\\", 0\""},
  {"_expect": false, "_note": "The Contoso endpoint agent registers its health check", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "NT AUTHORITY\\SYSTEM", "Name": "\"ContosoHealth\"", "Type": "Command Line", "Destination": "\"C:\\Program Files\\Contoso\\Agent\\health.exe --wmi\""},
  {"_expect": true, "_note": "An operator copies the agent's consumer name but runs their own command", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "NT AUTHORITY\\SYSTEM", "Name": "\"ContosoHealth\"", "Type": "Command Line", "Destination": "\"C:\\Program Files\\Contoso\\Agent\\health.exe --wmi & C:\\ProgramData\\svc.exe\""}
]
```
```yaml filter focus="8-11"
title: Contoso endpoint agent health check consumer
logsource:
  product: windows
  category: wmi_event
filter:
  rules:
    - 6f1b8e42-9d7c-4a35-b2e6-3c0a5d9f1e68 # New WMI event consumer
  selection:
    User: 'NT AUTHORITY\SYSTEM'
    Type: 'Command Line'
    Destination: '"C:\Program Files\Contoso\Agent\health.exe --wmi"'
  condition: not selection
```

The filter compares the whole `Destination` string, with Sysmon's surrounding quotes, so an operator who appends their own command to the agent's string still alerts. You shouldn't filter on the consumer `Name`, as the operator chooses it and will copy whatever name your agent uses.

## Cleaning up and hunting

Operators remove the subscription when they leave, and Sysmon logs that too, as events 19 to 21 with `Operation` set to `Deleted`. A deletion you cannot pair with a creation in your retention window means the subscription predates your logging, so look at the host. On a live host, `Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer` lists the consumers in the namespace where most of them live, and anything outside your filter file deserves a ticket. Attackers can create filters and consumers in other namespaces too, so on a host you suspect, repeat the query for each namespace that `Get-CimInstance -Namespace root -ClassName __NAMESPACE` returns, recursively, before calling it clean.

At execution time, a `CommandLineEventConsumer` payload runs as a child of `WmiPrvSE.exe`, which the [WMI remote execution](/docs/deeper/wmi-execution) parent rule also catches. A script consumer shows up as `scrcons.exe` starting at all, which SigmaHQ's [WMI Persistence - Script Event Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmi_persistence_script_event_consumer.yml) rule matches. If you don't run Sysmon, your hosts still write event 5861 to the WMI-Activity operational log, which SigmaHQ's [WMI Persistence](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/wmi/win_wmi_persistence.yml) rule reads.

## Severity

You should run the subscription rule at high. Outside a short list of management agents, which the filter file names by their full `Destination`, nothing on a workstation creates a permanent consumer, and each hit means code that will run as SYSTEM on the next matching event. The execution-time rules for `WmiPrvSE.exe` children and `scrcons.exe` are noisier on servers that run SCCM or monitoring scripts, so you're better off running them as medium-severity context next to this rule than as pages of their own.

## References

- [SigmaHQ: WMI Event Subscription](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_event_subscription.yml)
- [SigmaHQ: Suspicious Scripting in a WMI Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_susp_scripting.yml)
- [SigmaHQ: WMI Persistence - Script Event Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmi_persistence_script_event_consumer.yml)
- [SigmaHQ: WMI Persistence](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/wmi/win_wmi_persistence.yml)
- [ATT&CK T1546.003: Windows Management Instrumentation Event Subscription](https://attack.mitre.org/techniques/T1546/003/)
