---
icon: stream
title: Source and field validation
description: Confirm each log source arrives on time with the fields your rules read, and alert when a source drops, lags or loses a field.
---

A rule matches nothing, with no error from the SIEM, once its source stops arriving or the parser stops filling a field it reads. The rule still runs on schedule. The diagram follows one Sysmon event through Elastic Agent, Logstash and an ingest pipeline to a rule, and the ingest pipeline is where a field changes shape while the Logstash queue is where lag builds during an outage.

<Flow title="One Sysmon event on its way to a rule" :steps="[
  { label: 'Sysmon event 1', kind: 'event', sub: 'field User', group: 'Windows host', icon: 'microsoft' },
  { label: 'Elastic Agent', kind: 'service', sub: 'reads the event log', group: 'Windows host', etl: ['extract'], icon: 'elastic' },
  { label: 'Logstash', kind: 'service', sub: 'queues during an outage, lag builds here', via: 'Beats', etl: ['buffer'], icon: 'elastic' },
  { label: 'Ingest pipeline', kind: 'service', sub: 'User becomes user.name and user.domain', etl: ['transform'], icon: 'elastic' },
  { label: 'logs-* index', kind: 'store', sub: 'event.ingested stamped', etl: ['load'], icon: 'elastic' },
  { label: 'Detection rule', kind: 'query', sub: 'every 5 minutes', via: 'scheduled search', accent: true },
]" />

A rule needs its source to arrive, with its fields filled, before the search window closes.

| Property | Failure | Check |
| --- | --- | --- |
| Availability | The source or a host stops sending | Events per hour against a baseline, below |
| Field population | A parser change leaves a field empty | Empty share per field, below |
| Latency | Events arrive after the rule searched their window | [Time and missing events](/docs/time) |

A rule field the index doesn't hold is a conversion problem, which [Field mapping and normalisation](/docs/data-quality/field-mapping#ways-a-field-goes-wrong) catches in CI.

## A baseline per source

| Source | Events per hour | Lag, p95 | Fields to check | Rules reading it |
| --- | --- | --- | --- | --- |
| Sysmon, servers | 180,000 to 260,000 | 2 min | `CommandLine`, `ParentImage` | 140 |
| Windows Security, DCs | 40,000 to 90,000 | 4 min | `TargetUserName`, `IpAddress` | 35 |
| CloudTrail, all accounts | 6,000 to 20,000 | 12 min | `userIdentity.arn` | 60 |
| Okta System Log | 2,000 to 9,000 | 3 min | `actor.alternateId` | 18 |

A CloudTrail delay past 15 minutes blinds 60 rules at once. A Sysmon parser change that empties `CommandLine` blinds 140. The Splunk searches below are hand-written. They fill the first and fourth columns from a normal week.

```spl [Events per hour per source]
| tstats count WHERE index=* earliest=-7d@h latest=@h BY index, sourcetype, _time span=1h
| stats min(count) AS min_per_hour, median(count) AS median_per_hour, max(_time) AS last_hour BY index, sourcetype
| eval last_hour=strftime(last_hour, "%Y-%m-%d %H:%M")
```

```spl [Empty share of CommandLine, this week against last]
index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-14d@h latest=@h
| bin _time span=1h
| stats count AS events, count(eval(isnull(CommandLine) OR CommandLine="")) AS empty BY _time
| eval empty_share=round(empty/events, 3)
| fields _time, empty_share
| timewrap 1w
```

A source missing from the first search takes its techniques out of the [coverage count](/docs/coverage/scoping#techniques-your-logs-can-observe).

<Cards>
<Card href="/docs/deeper/silent-hosts#hosts-that-stopped-sending" title="Hosts that stopped sending">A query per SIEM for single silent hosts.</Card>
</Cards>

## Hosts missing from the SIEM

A laptop that joined the domain without Sysmon leaves the searches above unchanged, as it has no baseline to fall below. Anton Chuvakin puts such [unmanaged systems](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f) ahead of attacker skill among the reasons detection fails. Your domain controllers already know the machine, because its computer account asks for a Kerberos ticket and they log event 4768.

These hand-written searches list computer accounts that got a ticket in the last week and sent no Sysmon events.

```spl [Hand-written: Splunk]
index=windows earliest=-7d
    ((source="XmlWinEventLog:Security" EventCode=4768 Status=0x0 TargetUserName="*$")
    OR source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational")
| eval name=if(EventCode=4768, rtrim(TargetUserName, "$"), mvindex(split(host, "."), 0))
| eval machine=upper(substr(name, 1, 15))
| stats count(eval(EventCode!=4768)) AS sysmon_events max(_time) AS last_ticket
    values(IpAddress) AS addresses by machine
| where sysmon_events=0
```

```esql [Hand-written: ES|QL]
FROM logs-system.security-*, logs-windows.sysmon_operational-*
| WHERE @timestamp >= NOW() - 7 days
    AND (data_stream.dataset == "windows.sysmon_operational"
      OR (event.code == "4768" AND winlog.event_data.Status == "0x0"
        AND ENDS_WITH(winlog.event_data.TargetUserName, "$")))
| EVAL name = CASE(event.code == "4768",
    REPLACE(winlog.event_data.TargetUserName, "[$]", ""),
    MV_FIRST(SPLIT(host.name, ".")))
| EVAL machine = TO_UPPER(SUBSTRING(name, 1, 15))
| STATS sysmon_events = COUNT(*) WHERE data_stream.dataset == "windows.sysmon_operational",
    last_ticket = MAX(@timestamp), addresses = VALUES(winlog.event_data.IpAddress) BY machine
| WHERE sysmon_events == 0
```

The cut at 15 characters matches the usual length of a computer account name. Both searches need 4768 from every domain controller. Clusters and storage appliances have computer accounts too, so expect a few rows that can't run Sysmon, and keep them in a reviewed list.

Printers, personal laptops and most Linux servers have no computer account. Compare DHCP leases and cloud instance lists with your log sources to find those.

## Schema drift

An agent, integration or firmware upgrade can rename or drop a field with no error. Rerun the [field export](/docs/data-quality/field-mapping#mappings-from-your-field-list) after each upgrade. Diff it against the committed copy and run the [missing-fields script](/docs/data-quality/field-mapping#one-rule-three-schemas) in CI. For syslog appliances, [parser drift](/docs/coverage/telemetry#syslog-and-appliances) shows up as a parsed field going empty while the source still sends at its usual rate, which the empty-share search catches even though the events-per-hour search reports nothing wrong.

## Proving the whole path

Event baselines don't show that a rule fires and the alert reaches someone. A canary command on a test host times the path from collection to alert.

<Cards>
<Card href="/docs/health">The canary procedure on managed platforms.</Card>
</Cards>

## References

- [Anton Chuvakin: Why is Threat Detection Hard? (2020)](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
