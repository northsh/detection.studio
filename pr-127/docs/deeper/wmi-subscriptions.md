# WMI event subscriptions

> Catch permanent WMI event subscriptions from Sysmon events 19 to 21, with an allowlist instead of a list of bad commands.

Source: https://detection.studio/docs/deeper/wmi-subscriptions

A program keeps starting after a reboot, but you can't find a scheduled task or a startup entry for it. Check the WMI repository for a subscription that runs the program when a condition is met.

> [!TIP] Page summary
> - Log Sysmon events 19, 20 and 21, and alert on every event 20 (a new consumer) at high severity.
> - Allow your own management software in a [filter file](https://detection.studio/docs/filtering) by the creating account and the full consumer command.
> - Collect `Microsoft-Windows-WMI-Activity/Operational` event 5861 as well, for hosts where Sysmon is missing or its configuration skips WMI.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [WMI event subscriptions](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-19-wmievent-wmieventfilter-activity-detected) | Sysmon events 19, 20 and 21: a WMI event filter, a consumer, or the binding between them is registered | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) events 19, 20 and 21 |

## Persistence inside the repository

A permanent WMI event subscription runs an operator's code as SYSTEM, while Run keys, the Startup folder and Task Scheduler show nothing. It is three objects in the `root\subscription` namespace. An event filter is a WMI Query Language (WQL) query that says when to fire, an event consumer says what to run, and a binding joins the two. The WMI service then runs the consumer every time the query matches. A common trigger is a few minutes after boot, written as a query on `Win32_PerfFormattedData_PerfOS_System` where `SystemUpTime` passes a threshold.

`CommandLineEventConsumer` and `ActiveScriptEventConsumer` are the two consumer classes that can run code. The first starts a process as a child of `WmiPrvSE.exe`. The second runs VBScript or JScript inside `scrcons.exe`, so no `wscript.exe` or `cscript.exe` appears. The operator can create all three objects with `Set-WmiInstance` in PowerShell, by compiling a MOF file with `mofcomp.exe`, or remotely over DCOM from another host. Sysmon logs the subscription on the target in each case.

| Sysmon event | Object | Fields |
| --- | --- | --- |
| 19 | Event filter | `Name`, `EventNamespace`, `Query` |
| 20 | Event consumer | `Name`, `Type` (`Command Line` or `Script`), `Destination` |
| 21 | Binding | `Consumer`, `Filter` |

A new subscription produces all three events in the table. To get one alert per consumer, alert on event 20 alone. It shows you the part of the subscription that runs.

## Common rule failures

The rule below lists script hosts, download cradles and encoded commands to look for in the consumer. It is close to SigmaHQ's [Suspicious Scripting in a WMI Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_susp_scripting.yml).

```sigma live exercise focus="8-14"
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

Two of the three attacks get through, as neither contains a string on the list. Before reading on, decide whether you would add `WScript.Shell` and `ProgramData` to the list or drop the list altogether.

## How to fix it

> [!SUCCESS]- Show the answer
> A list of bad commands misses the next one an operator picks. New consumers are rare on a managed fleet. They come from a few agents and vendor drivers that install once. The fixed rule alerts on every new consumer and your filter names the ones you trust. SigmaHQ makes the same trade in [WMI Event Subscription](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_event_subscription.yml), which matches events 19, 20 and 21 at medium and lists vetted local use as its one false positive.

```sigma live focus="7-9"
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

The filter compares the whole `Destination` string, with Sysmon's surrounding quotes. An operator who appends their own command to the agent's string still alerts. Don't filter on the consumer `Name`. The operator chooses it and can copy your agent's.

## Cleaning up and hunting

Operators remove the subscription when they leave. Sysmon logs that too, as events 19 to 21 with `Operation` set to `Deleted`. A deletion you cannot pair with a creation in your retention window means the subscription predates your logging. Look at the host.

On a live host, list the consumers in the namespace where most of them live. Anything outside your filter file deserves a ticket.

```powershell
Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer

# Other namespaces to repeat it in
Get-CimInstance -Namespace root -ClassName __NAMESPACE
```

Attackers can create filters and consumers in other namespaces too. On a host you suspect, repeat the first query for each namespace the second returns, recursively, before calling it clean.

At execution time, a `CommandLineEventConsumer` payload runs as a child of `WmiPrvSE.exe`, which the [WMI remote execution](https://detection.studio/docs/deeper/wmi-execution) parent rule also catches. A script consumer shows up as `scrcons.exe` starting at all, which SigmaHQ's [WMI Persistence - Script Event Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmi_persistence_script_event_consumer.yml) rule matches. If you don't run Sysmon, your hosts still write event 5861 to the WMI-Activity operational log, which SigmaHQ's [WMI Persistence](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/wmi/win_wmi_persistence.yml) rule reads.

## Severity

The subscription rule belongs at high. Each hit means code that will run as SYSTEM on the next matching event. Outside a short list of management agents, which the filter file names by their full `Destination`, few programs create a permanent consumer. The execution-time rules for `WmiPrvSE.exe` children and `scrcons.exe` are noisier on servers that run SCCM or monitoring scripts, so run them at medium severity as context next to this rule instead of paging on them.

## Hunting tips

Where a host group can't run Sysmon, WMI can report on itself. Mandiant's [WMI vs. WMI](https://cloud.google.com/blog/topics/threat-intelligence/wmi-vs-wmi-monitor) registers a permanent subscription of its own that watches for new `__EventConsumer` instances and writes each one to the Application log through `NTEventLogEventConsumer`, so your Windows event forwarding picks it up. Their [WMI_Monitor](https://github.com/realparisi/WMI_Monitor) script does the setup. Check from your configuration management that it still exists. An operator with SYSTEM can delete it like any other subscription.

Image loads show a subscription running even when it was created before you started collecting event 20. `WmiPrvSE.exe` loads `wbemcons.dll` to run a `CommandLineEventConsumer`, and `scrcons.exe` loads `vbscript.dll`, `wshom.ocx` or `scrrun.dll` for a script consumer, which the two image load rules in the table below match. Run them as a hunt across the fleet on the day you turn on WMI logging.

## Prevention and testing

Start Defender's attack surface reduction (ASR) rule "Block persistence through WMI event subscription" in audit mode. Monitoring agents create subscriptions too. Then switch the action to `Enabled`. Microsoft asks for extensive testing in audit mode where you run Configuration Manager. Its client relies heavily on WMI.

```powershell
$rule = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'
Add-MpPreference -AttackSurfaceReductionRules_Ids $rule `
  -AttackSurfaceReductionRules_Actions AuditMode
```

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) creates a filter, a command line consumer and the binding between them. The fixed rule should alert on the consumer.

```powershell
$guid = '3c64f177-28e2-49eb-a799-d767b24dd1e0'
Invoke-AtomicTest T1546.003 -TestGuids $guid
Invoke-AtomicTest T1546.003 -TestGuids $guid -Cleanup
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Persistence via WMI Event Subscription - CommandLineEventConsumer](https://detection.studio/labs/replay?test=T1546.003-1) | 3, up to medium |
| [Persistence via WMI Event Subscription - ActiveScriptEventConsumer](https://detection.studio/labs/replay?test=T1546.003-2) | 3, up to high |
| [Turla WMI Persistence - Dual Filter with Base64 Payload](https://detection.studio/labs/replay?test=T1546.003-4) | 3, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [WMI Persistence - Command Line Event Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_wmi_persistence_commandline_event_consumer.yml) | SigmaHQ/sigma | `WmiPrvSE.exe` loading `wbemcons.dll` when a command line consumer runs |
| [WMI ActiveScriptEventConsumers Activity Via Scrcons.EXE DLL Load](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_scrcons_wmi_scripteventconsumer.yml) | SigmaHQ/sigma | Script engine DLLs loaded into `scrcons.exe` when a script consumer runs |
| [Suspicious Encoded Scripts in a WMI Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_susp_encoded_scripts.yml) | SigmaHQ/sigma | Base64 PE headers and `WriteProcessMemory` inside event 20's `Destination`, with `base64offset` |
| [Powershell WMI Persistence](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_wmi_persistence.yml) | SigmaHQ/sigma | `New-CimInstance` creating a filter or consumer in `root/subscription`, from script block logs |
| [NewActiveScriptEventConsumer Creation Attempt via Wmic.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmic_eventconsumer_creation.yml) | SigmaHQ/sigma | `wmic` creating an `ActiveScriptEventConsumer` on the command line |
| [WMI Persistence - Security](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_wmi_persistence.yml) | SigmaHQ/sigma | Security event 4662 on a WMI namespace named `subscription`, for hosts without Sysmon |
| [WMI registration](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-WMI%20event%20registration.yaml) | mdecrevoisier/SIGMA-detection-rules | Every Sysmon event 19, 20 and 21, experimental and noisier than alerting on event 20 alone |

## References

- [SigmaHQ: WMI Event Subscription](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_event_subscription.yml)
- [SigmaHQ: Suspicious Scripting in a WMI Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/wmi_event/sysmon_wmi_susp_scripting.yml)
- [SigmaHQ: WMI Persistence - Script Event Consumer](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmi_persistence_script_event_consumer.yml)
- [SigmaHQ: WMI Persistence](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/wmi/win_wmi_persistence.yml)
- [ATT&CK T1546.003: Windows Management Instrumentation Event Subscription](https://attack.mitre.org/techniques/T1546/003/)
- [Mandiant: WMI vs. WMI, monitoring for malicious activity](https://cloud.google.com/blog/topics/threat-intelligence/wmi-vs-wmi-monitor)
- [GitHub: realparisi/WMI_Monitor](https://github.com/realparisi/WMI_Monitor)
