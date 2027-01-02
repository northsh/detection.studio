---
icon: windows
title: Windows logging
description: The channels, sensors and files Windows logs to, the settings that make Splunk, Elastic Agent and event forwarding miss events, and a check for each one.
---

A Windows agent can report that it's healthy while it collects only one of the logs you need. Pick an event you're missing and follow its route. Did Windows write it, did it stay in the log long enough for the agent to read it, and did it reach your SIEM?

For the meaning of an individual event ID, [Microsoft's reference and the other guides](#guides-to-follow) cover many more events than this handbook does.

<Flow title="Four places a Windows event goes missing" mode="push" :steps="[
  { label: 'Audit policy', kind: 'decision', sub: 'event switched off', icon: 'microsoft', group: 'Windows host' },
  { label: 'Event log', kind: 'store', sub: 'overwritten when full', via: 'writes', icon: 'microsoft', group: 'Windows host' },
  { label: 'Agent', kind: 'service', sub: 'channel not named', via: 'reads', etl: ['extract', 'buffer'], group: 'Windows host' },
  { label: 'SIEM', kind: 'store', sub: 'wrong time or field', via: 'forwards', etl: ['transform', 'load'], accent: true, group: 'Search' },
]" />

> [!TIP] Page summary
> - Run `auditpol /get /category:*` on one server and one domain controller, and compare the output with the policy you meant to deploy.
> - Measure [how many hours each log holds](#log-size-and-overwriting). Raise any log that holds less than your longest agent outage.
> - Compare the channels on a host with the inputs in your agent's configuration.
> - Check which account the agent runs as, and that it can read the Security log.
> - Search for [record ID gaps](#gaps-in-record-ids) per host once a week.

## Channels, sensors and files

Start with the provider, the program or driver that writes an event to a channel. Most channels store events in an `.evtx` file under `C:\Windows\System32\winevt\Logs`. Agents read them through the Windows Event Log API. Check the exceptions below before assuming your agent can collect a log that way.

| Route | Examples | Watch for |
| --- | --- | --- |
| Classic logs | Security, System, Application | Security depends on the [audit policy](#audit-policy) |
| Admin and Operational channels | PowerShell, Defender, Task Scheduler, [others](/docs/sources/windows-channels) | An agent reads only the channels you name, and some start disabled |
| Analytic and Debug channels | DNS Server analytic log, LDAP client | Off by default, high volume, and enabling one clears the events it held |
| Event Tracing for Windows (ETW) sessions | `Microsoft-Windows-LDAP-Client` provider | Events exist only while something is listening, such as SilkETW or an endpoint sensor |
| Sysmon | `Microsoft-Windows-Sysmon/Operational` | A driver and service you [install and configure](/docs/sources/windows-endpoint) |
| Endpoint detection and response (EDR) sensors | Defender for Endpoint, CrowdStrike | Events go to the vendor's cloud and skip the event log, so your SIEM needs a separate export |
| Text files | IIS, DHCP Server, `pfirewall.log`, PowerShell transcripts | Each needs a file input, and [time zones differ](#clocks-and-time-zones) |

List what a host has before you decide what to collect. This prints every enabled channel that holds events, busiest first.

```powershell [Channels in use on this host]
Get-WinEvent -ListLog * -ErrorAction SilentlyContinue |
  Where-Object { $_.IsEnabled -and $_.RecordCount } |
  Sort-Object RecordCount -Descending |
  Select-Object LogName, RecordCount, LogMode, @{ n = 'MaxMB'; e = { $_.MaximumSizeInBytes / 1MB } }
```

> [!TIP] Files that agents forget
> - **IIS** writes one folder per site, so a new site needs the input to use a wildcard.
> - **Windows Firewall** logs nothing to `pfirewall.log` until you turn on logging of dropped packets. The file defaults to 4 MB, and Microsoft suggests at least 20 MB.
> - **DHCP Server** keeps its audit log in `%windir%\System32\Dhcp`. Without it you can't tie an address in an alert to the laptop that held it that day.
> - **DNS Server** analytic events go to an `.etl` file, which an event log input may not follow. Sysmon event 22 on the clients is often easier to collect.

## Audit policy

A default Windows install logs little of what detection needs. Security event 4688 leaves `CommandLine` empty until a second policy is set, and consistent coverage of PowerShell event 4104 requires script block logging. Deploy these settings through Group Policy so new hosts get them too, and use the commands below to see the settings or fix a single host.

```powershell [Process creation and PowerShell logging]
# 1. Record process creation (Advanced Audit Policy > Detailed Tracking)
auditpol /set /subcategory:"Process Creation" /success:enable

# 2. Include the command line in 4688 (Administrative Templates >
#    System > Audit Process Creation > Include command line in process creation events)
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1

# 3. Script block logging (event 4104) for Windows PowerShell 5.1
reg add "HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1

# 4. PowerShell 7 reads its own policy key and logs to the PowerShellCore/Operational channel
reg add "HKLM\Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1
```

If a setting looks right on one machine but the expected events are missing on another, check which Group Policy settings took effect. The cases below can undo an audit setting that appeared correct when you configured it.

| Mistake | Result | Fix or check |
| --- | --- | --- |
| Mixing the nine basic audit settings with the advanced ones | Results you can't predict from either policy | Use the advanced settings only, and enable "Audit: Force audit policy subcategory settings" |
| Setting Failure on the domain and Success on an OU | The OU gets Success alone, because the lower policy replaces the higher one | Set Success and Failure together in the policy closest to the host |
| Fixing one server with `auditpol /set` | A policy with advanced settings clears it at the next refresh | Change the policy |
| Reading `rsop.msc` as proof | It can report a policy as applied when the host ignores it | Read `auditpol /get /category:*` on the host |
| Collecting `Microsoft-Windows-PowerShell/Operational` alone | Scripts run in PowerShell 7 are missing | Add `PowerShellCore/Operational` |

> [!WARNING] Event 4688 without command lines
> Dashboards look healthy while every rule on `CommandLine` matches nothing, because the events still arrive with an empty field. Open one 4688 event by hand after rollout and check the command line is there.

Script blocks can contain secrets, so Microsoft recommends Protected Event Logging alongside script block logging. Domain controllers need [audit entries on directory objects](/docs/sources/active-directory) on top of the policy.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon used built-in tools such as `ntdsutil` and `netsh`, and the [hunting queries Microsoft published](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) match on command-line arguments alone. Without command lines, none of them fire.

## Log size and overwriting

Windows keeps writing to the event log while the agent is offline. By default, once the log fills, new events overwrite the oldest ones. How much time you have to get the agent running again depends on the size of the log and how busy the host is.

Yamato Security lists the default sizes as 20 MB for Security, System and Application, 15 MB for PowerShell and 1 MB for most other channels.

```powershell [Hours of events each log holds]
'Security', 'System', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational' | ForEach-Object {
  $log = Get-WinEvent -ListLog $_
  $first = Get-WinEvent -LogName $_ -Oldest -MaxEvents 1
  [pscustomobject]@{
    Log   = $_
    MaxMB = $log.MaximumSizeInBytes / 1MB
    Hours = [math]::Round(((Get-Date) - $first.TimeCreated).TotalHours, 1)
  }
}
```

Imagine the agent stops on Friday evening. By the time you find out on Monday morning, how much of Friday's log will still be there?

Start with your busiest hosts. If a full 128 MB Security log on one of those machines holds 6 hours of events, you'll need about 1.5 GB to cover 72 hours at the same rate. A log that hasn't filled yet won't give you the same measure of its capacity.

```powershell [Set the size]
wevtutil sl Security /ms:1610612736
wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:1073741824
```

> [!TIP] Settings that lose events in a full log
> - Leave retention on overwrite. With "Do not overwrite events" set, Windows drops new events once the log is full and writes 1104.
> - Group Policy has built-in size settings for the classic logs. Size the other channels with a scheduled task or startup script that runs `wevtutil`.
> - Alert on 1101 and 4612. Both mean Windows discarded audit events before they reached the log, where an agent could have read them.
> - Alert on 1102 and System 104, which record [a cleared log](/docs/deeper/log-tampering).

## Splunk Universal Forwarder

The forwarder reads each channel you name in `inputs.conf` and saves its position, so a restart resumes where it stopped. The settings below undo that, and most of them leave the forwarder looking healthy.

| Mistake | Result | Fix or check |
| --- | --- | --- |
| A mistyped channel name | That input collects nothing while the others work | Copy names from `Get-WinEvent -ListLog *` |
| Installing 9.1 or later with its defaults | The forwarder runs as a virtual account, which may not be able to read Security or Sysmon | Add the account to Event Log Readers and restart the service |
| `current_only = true` | Events written while the forwarder was stopped are skipped | Keep the default, `false` |
| Leaving `maxKBps` at 256 on a domain controller or collector | Events queue on the host and arrive late, and the log can wrap first | Raise it in `limits.conf`, and search `_internal` for `has reached maxKBps` |
| `useACK = false` | Events in flight are lost when an indexer fails | Set `useACK = true` in `outputs.conf` |
| Turning on `renderXml` with old blacklists | Filters on `EventCode` or `Message` keys stop working | Rewrite them with `$XmlRegex` |
| Monitoring `.evtx` files directly | Windows locks a live log, so the read fails | Use a `WinEventLog://` input |

```ini [inputs.conf]
[WinEventLog://Security]
disabled = 0
renderXml = true

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
renderXml = true

[WinEventLog://PowerShellCore/Operational]
disabled = 0
renderXml = true
```

```powershell [Check and fix the forwarder's account]
(Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'").StartName
net localgroup "Event Log Readers" "NT SERVICE\SplunkForwarder" /add
Restart-Service SplunkForwarder
```

> [!TIP] Read-only is enough
> Splunk's installer also offers `SeSecurityPrivilege`, which lets the forwarder clear the Security log as well as read it. Splunk recommends Event Log Readers if you don't want that.

`renderXml` also changes the source name from `WinEventLog:` to `XmlWinEventLog:`, so pick one format for the whole estate.

<Cards>
<Card href="/docs/splunk#windows-data-in-splunk" title="Windows data in Splunk">What each format does to your rules.</Card>
</Cards>

## Elastic Agent

Elastic splits Windows channels across two integrations. If you've set up one and can already see Windows events in the dashboards, check the table below to see which channels you still need to collect through the other integration.

| Mistake | Result | Fix or check |
| --- | --- | --- |
| Adding only the Windows integration | No Security, System or Application events | Add the System integration, which owns those three |
| Adding only the System integration | No Sysmon, PowerShell, Defender or AppLocker events | Add the Windows integration |
| Using Custom Windows Event Logs for other channels without a pipeline | Events arrive without ECS (Elastic Common Schema) fields, and prebuilt rules miss them | Write an ingest pipeline for each one |
| Leaving `ignore_older` at `72h` | A laptop off for a week loses the older events | Raise it to your longest expected absence |
| Listing more than 22 event IDs | Some Windows versions refuse the query, and the channel isn't read | Filter with a `drop_event` processor |
| Assuming a policy reached a channel that doesn't exist | From 9.2, a missing channel only logs a warning | Search per host for datasets you expect and don't see |

Search the agent's own logs for `Bookmarked event not found`. From version 9.4 the agent writes it when the log wrapped past the agent's last position, and it means events were lost on that host. Set a [bigger log](#log-size-and-overwriting), as the agent [buffers in memory only](/docs/coverage/telemetry#siem-agents).

## Windows Event Forwarding

Windows Event Forwarding (WEF) sends events to a collector server without an extra agent. Before you set up a subscription, check that the source computer already records the events you want to forward and keeps them long enough for the collector to pick them up. WEF can't enable a channel, resize a log or change the audit policy.

| Mistake | Result | Fix or check |
| --- | --- | --- |
| Not giving Network Service access | Every channel forwards except Security | Add Network Service to Event Log Readers by Group Policy |
| Choosing the bandwidth-saving delivery mode | Events arrive up to 6 hours late, outside most look-backs | Run `wecutil ss <name> /cm:MinLatency`, which waits 30 seconds. Normal waits up to 15 minutes |
| Relying on the collector to report loss | A log that wraps while a client is offline leaves no trace on the collector | Size the client's log, and search for [gaps](#gaps-in-record-ids) |
| Leaving "read existing events" off | Events from before the client joined stay behind | Turn it on for hosts under investigation |
| Reading a subscription in the wrong format | Splunk or Winlogbeat can't build the message text | Both expect `RenderedText` on ForwardedEvents. For `Events`, set `wec_event_format = raw_event` in Splunk |
| Sending the whole estate to one collector | The backlog grows and memory runs out | Plan for 3,000 events a second and 2,000 to 4,000 clients per collector |
| Grouping alerts by the agent's host | Every alert names the collector | Use the event's own `Computer` field |

When a subscription fails, the client records the error in `Microsoft-Windows-Forwarding/Operational`, listed in Event Viewer as Eventlog-ForwardingPlugin. Collect that channel by another route so you'll still hear about the failure if the client loses contact with the collector.

## Clocks and time zones

Windows stores event log records in UTC, whatever zone the host displays. Text files differ by product and sometimes by a setting, so give each file input an explicit time zone. Then compare one event with a clock.

| Log | Time in the record |
| --- | --- |
| Event log XML, `TimeCreated` | UTC |
| IIS in W3C format | UTC, even with "Use local time for file naming and rollover" ticked |
| IIS in its own format | Local time |
| NCSA format | Local time with the UTC offset |
| DHCP Server audit log | A date and time with no zone |

> [!TIP] Keep time consistent
> - Run servers in UTC where you can. It removes the hour that repeats when daylight saving ends.
> - Set the zone in the parser for each local-time file, per site if your servers span zones.
> - Look for lag that is a whole number of hours. It usually means [a wrong time zone](/docs/time#timestamps-in-the-future), and rules search the wrong window.
> - Compare index time with event time to catch [a clock that was changed](/docs/deeper/time-tampering#index-time-against-event-time).

## Gaps in record IDs

Windows numbers the events in each channel in sequence. If you're collecting the whole channel and you can find the events on either side of a missing record ID in your SIEM, you have a specific gap to investigate on that host.

The hand-written searches below compare the range of IDs on each host with the number of events that arrived. Leave out any channel you filter. A blacklist creates gaps on purpose.

```spl [Splunk, with renderXml on]
index=windows source="XmlWinEventLog:Security" earliest=-24h@h latest=-1h@h
| stats min(EventRecordID) AS first, max(EventRecordID) AS last, dc(EventRecordID) AS received BY host
| eval missing = last - first + 1 - received
| where missing > 0
| sort - missing
```

```esql [Elastic]
FROM logs-system.security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW() - 1 hour
| EVAL id = TO_LONG(winlog.record_id)
| STATS first_id = MIN(id), last_id = MAX(id), received = COUNT(*) BY host.name
| EVAL missing = last_id - first_id + 1 - received
| WHERE missing > 0
| SORT missing DESC
```

Clearing a log restarts the numbering. If you see one huge gap in the results, look for System event 104 on that host before you blame the agent. For a gap in the Security log, check for 1102 as well. You'll need a separate check for machines that stopped sending events altogether, since they won't appear in the results.

<Cards>
<Card href="/docs/deeper/silent-hosts#hosts-that-stopped-sending" title="Hosts that stopped sending">The search for hosts missing from these results.</Card>
<Card href="/docs/data-quality/validation#a-baseline-per-source" title="A baseline per source">Catch a drop across the whole fleet.</Card>
</Cards>

> [!TIP] Prove it with one command
> Run `whoami /all` on a test host in each site and search for its command line in the SIEM. It tests the audit policy, the agent and the field mapping together. Schedule it, and [alert when it doesn't arrive](/docs/health).

## Guides to follow

Pick one baseline. Deploy it as written, wait a week, and tune it from what you measured.

| You need | Start with |
| --- | --- |
| An audit policy to deploy | [Microsoft's recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), by OS and role |
| Sizes and settings that suit Sigma rules | [Yamato Security's guide](https://github.com/Yamato-Security/EnableWindowsLogSettings), which estimates that defaults support 10 to 20% of Sigma rules |
| A setup page per Elastic rule | [Elastic's audit policy guides](https://github.com/elastic/detection-rules/tree/main/docs/audit_policies/windows) |
| Event forwarding | [Microsoft's intrusion detection guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection), then [Palantir's subscriptions](https://github.com/palantir/windows-event-forwarding) |
| Hardening for the whole host | [Microsoft's security baselines](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines) |
| The meaning of one event ID | [Microsoft's Security auditing reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-audit-policy-settings) |
| Domain controllers and certificate authorities | [Domain controller logging](/docs/sources/active-directory) |
| Sysmon | [Sysmon setup](/docs/sources/windows-endpoint) |

## References

- [ASD's ACSC: Windows event logging and forwarding](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/windows-event-logging-and-forwarding)
- [NSA Cybersecurity: Event Forwarding Guidance](https://github.com/nsacyber/Event-Forwarding-Guidance)
- [Microsoft: Advanced security auditing FAQ](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-auditing-faq)
- [Microsoft: Event channel types](https://learn.microsoft.com/en-us/windows/win32/wes/eventmanifestschema-channeltype-complextype)
- [Microsoft: Event 4612, audit messages discarded](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4612)
- [Microsoft: Event 1101, audit events dropped](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/dd315606(v=ws.10))
- [Microsoft: Event 1104, the security log is full](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1104)
- [Microsoft: Event forwarding performance](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/configure-eventlog-forwarding-performance)
- [Microsoft: Windows Firewall logging](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging)
- [Microsoft: IIS logging](https://learn.microsoft.com/en-us/iis/manage/provisioning-and-managing-iis/configure-logging-in-iis)
- [Microsoft: DNS logging and diagnostics](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-logging-and-diagnostics)
- [Microsoft: PowerShell logging](https://github.com/MicrosoftDocs/PowerShell-Docs/blob/main/reference/7.4/Microsoft.PowerShell.Core/About/about_Logging_Windows.md)
- [Splunk: Monitor Windows event log data](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-windows-data/monitor-windows-event-log-data-with-splunk-enterprise)
- [Splunk: Install a Windows universal forwarder](https://help.splunk.com/en/splunk-enterprise/forward-and-process-data/universal-forwarder-manual/9.4/install-the-universal-forwarder/install-a-windows-universal-forwarder)
- [Elastic: System integration](https://www.elastic.co/docs/reference/integrations/system)
- [Elastic: Windows integration](https://www.elastic.co/docs/reference/integrations/windows)
