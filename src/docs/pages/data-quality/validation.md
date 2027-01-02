---
icon: stream
title: Source and field validation
description: Confirm each log source arrives on time with the fields your rules read, and alert when a source drops, lags or loses a field.
---

A scheduled rule can run without errors long after its source stops sending events. Even when the volume looks normal, open a recent event and check the field your rule reads. The parser may have stopped filling it.

Follow the Sysmon event below from Elastic Agent through Logstash and the ingest pipeline to the rule. During an outage, events can back up in the Logstash queue. Once they reach the ingest pipeline, watch how a field changes shape.

<Flow title="One Sysmon event on its way to a rule" :steps="[
  { label: 'Sysmon event 1', kind: 'event', sub: 'field User', group: 'Windows host', icon: 'microsoft' },
  { label: 'Elastic Agent', kind: 'service', sub: 'reads the event log', group: 'Windows host', etl: ['extract'], icon: 'elastic' },
  { label: 'Logstash', kind: 'service', sub: 'queues during an outage, lag builds here', via: 'Beats', etl: ['buffer'], icon: 'elastic' },
  { label: 'Ingest pipeline', kind: 'service', sub: 'User becomes user.name and user.domain', etl: ['transform'], icon: 'elastic' },
  { label: 'logs-* index', kind: 'store', sub: 'event.ingested stamped', etl: ['load'], icon: 'elastic' },
  { label: 'Detection rule', kind: 'query', sub: 'every 5 minutes', via: 'scheduled search', accent: true },
]" />

For the rule to have a chance of matching, the event has to arrive before the search window closes and the fields the rule reads must contain usable values. You'll need a separate check for each condition.

| Property | Failure | Check |
| --- | --- | --- |
| Availability | The source or a host stops sending | Events per hour against a baseline, below |
| Field population | A parser change leaves a field empty | Empty share per field, below |
| Latency | Events arrive after the rule searched their window | [Time and missing events](/docs/time) |

When the field itself is missing from the index, compare the mapping with a raw event to see whether the query uses a different name or the collector lost the value. [Field mapping and normalisation](/docs/data-quality/field-mapping#ways-a-field-goes-wrong) explains which of those gaps you can catch in CI.

## A baseline per source

| Source | Events per hour | Lag, p95 | Fields to check | Rules reading it |
| --- | --- | --- | --- | --- |
| Sysmon, servers | 180,000 to 260,000 | 2 min | `CommandLine`, `ParentImage` | 140 |
| Windows Security, DCs | 40,000 to 90,000 | 4 min | `TargetUserName`, `IpAddress` | 35 |
| CloudTrail, all accounts | 6,000 to 20,000 | 12 min | `userIdentity.arn` | 60 |
| Okta System Log | 2,000 to 9,000 | 3 min | `actor.alternateId` | 18 |

The impact of a delay depends on the rules that share the source. In the example below, a CloudTrail delay beyond 15 minutes affects 60 rules at once. A change to the Sysmon parser that leaves `CommandLine` empty affects 140.

Choose a normal week for comparison. The hand-written Splunk searches below give you the figures for the first and fourth columns.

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

A baseline built from received events leaves out machines that have yet to send their first event. Anton Chuvakin cites the difficulty of keeping track of an IT estate, including [unmanaged systems](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f), as the main reason detection is hard.

To find those machines you need another record of their presence. Start with sign-ins for domain members and use network records for machines the domain doesn't know about. The searches below are hand-written and haven't been run on a live SIEM.

### Domain computers without the sensor

Your domain controllers know every joined machine that signs in, because its computer account asks for a Kerberos ticket and they log event 4768. These searches list computer accounts that got a ticket in the last week and sent no Sysmon events.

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

Check that you receive 4768 from every domain controller before interpreting these results. The searches shorten the Sysmon host name to match the 15 characters Windows keeps in a computer account name. If two long names share those first 15 characters, their records can merge and hide a silent machine.

You may also find clusters and storage appliances in the results because they have computer accounts. Keep a reviewed list of the ones that can't run Sysmon.

### Machines outside the domain

A contractor's laptop or a forgotten Linux server has no computer account, so the ticket search misses it. The network still sees it. This Splunk search lists names in the DHCP log that sent nothing to any other index. `dest_nt_host` and `dest_ip` are the names in Splunk's [Network Sessions data model](https://github.com/splunk/pytest-splunk-addon/blob/main/pytest_splunk_addon/data_models/Network_Sessions.json), and an add-on that doesn't follow it uses others.

```spl [Hand-written: Splunk]
index=dhcp earliest=-7d dest_nt_host=*
| eval machine=upper(mvindex(split(dest_nt_host, "."), 0))
| stats max(_time) AS last_lease values(dest_ip) AS addresses by machine
| append [ | tstats count where index=* NOT index=dhcp earliest=-7d by host
    | eval machine=if(match(host, "^[0-9.]+$"), host, upper(mvindex(split(host, "."), 0)))
    | eval sends_logs=1 ]
| stats max(sends_logs) AS sends_logs max(last_lease) AS last_lease
    values(addresses) AS addresses by machine
| where isnull(sends_logs) AND isnotnull(last_lease)
```

Phones and printers fill the first run, so leave out their VLANs and guest Wi-Fi. A syslog source that Splunk records by address can't match a name, so its machine is listed although it sends logs. The client picks the name in a lease and may send none, and a server with a fixed address doesn't ask for one.

For those, compare `IpAddress` in successful user logons (4624) and tickets (4768) with the addresses of hosts that send logs. Expect more noise from that comparison. Leases move an address to another machine within the week, and a NAT gateway or VPN pool puts many machines behind one address.

## Schema drift

An upgrade to an agent, integration or device firmware can change field names without causing an error. After each upgrade, repeat the [field export](/docs/data-quality/field-mapping#mappings-from-your-field-list) and compare it with the copy in your repository. Run the [missing-fields script](/docs/data-quality/field-mapping#one-rule-three-schemas) in CI so you can see which rules depend on fields that disappeared.

With syslog appliances, [parser drift](/docs/coverage/telemetry#syslog-and-appliances) may leave the field in place but empty. Compare the two searches. A change in the share of empty values can reveal a problem that you'd miss if you relied on the number of events arriving each hour to tell you whether the source was healthy.

## Proving the whole path

Even if the source and field checks pass, you still need to know whether the rule fires and the resulting alert reaches someone. Running a canary command on a test host lets you time that path from collection to alert.

<Cards>
<Card href="/docs/health">The canary procedure on managed platforms.</Card>
</Cards>

## References

- [Anton Chuvakin: Why is Threat Detection Hard? (2020)](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
