# Source and field validation

> Confirm each log source arrives on time with the fields your rules read, and alert when a source drops, lags or loses a field.

Source: https://detection.studio/docs/data-quality/validation

A scheduled rule can run without errors long after its source stops sending events. You'll see the same silence if a parser stops filling a field the rule reads.

Follow the Sysmon event below from Elastic Agent through Logstash and the ingest pipeline to the rule. During an outage, events can back up in the Logstash queue. Once they reach the ingest pipeline, watch how a field changes shape.

<Flow title="One Sysmon event on its way to a rule" :steps="[
  { label: 'Sysmon event 1', kind: 'event', sub: 'field User', group: 'Windows host', icon: 'microsoft' },
  { label: 'Elastic Agent', kind: 'service', sub: 'reads the event log', group: 'Windows host', etl: ['extract'], icon: 'elastic' },
  { label: 'Logstash', kind: 'service', sub: 'queues during an outage, lag builds here', via: 'Beats', etl: ['buffer'], icon: 'elastic' },
  { label: 'Ingest pipeline', kind: 'service', sub: 'User becomes user.name and user.domain', etl: ['transform'], icon: 'elastic' },
  { label: 'logs-* index', kind: 'store', sub: 'event.ingested stamped', etl: ['load'], icon: 'elastic' },
  { label: 'Detection rule', kind: 'query', sub: 'every 5 minutes', via: 'scheduled search', accent: true },
]" />

The event must arrive before the search window closes, with a value in each field the rule reads.

| Property | Failure | Check |
| --- | --- | --- |
| Availability | The source or a host stops sending | Events per hour against a baseline, below |
| Field population | A parser change leaves a field empty | Empty share per field, below |
| Latency | Events arrive after the rule searched their window | [Time and missing events](https://detection.studio/docs/time) |

A rule field the index doesn't hold is a conversion problem, which [Field mapping and normalisation](https://detection.studio/docs/data-quality/field-mapping#ways-a-field-goes-wrong) catches in CI.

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

A source missing from the first search takes its techniques out of the [coverage count](https://detection.studio/docs/coverage/scoping#techniques-your-logs-can-observe).

- [Hosts that stopped sending](https://detection.studio/docs/deeper/silent-hosts#hosts-that-stopped-sending): A query per SIEM for single silent hosts.

## Hosts missing from the SIEM

A machine that has sent nothing leaves the searches above unchanged, as it has no baseline to fall below. Anton Chuvakin gives messy IT, [unmanaged systems](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f) included, as the top reason that detection is hard. A joined computer without the sensor needs a different search from a machine the domain has no record of. The searches below are hand-written and haven't been run on a live SIEM.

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

Windows cuts a computer account name at 15 characters, so the searches cut the Sysmon host name too. Long names that share their first 15 characters merge into one row, and a silent machine can hide behind the other. Both searches need 4768 from every domain controller. Clusters and storage appliances have computer accounts too, so expect a few rows that can't run Sysmon, and keep them in a reviewed list.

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

An agent, integration or firmware upgrade can rename or drop a field with no error. Rerun the [field export](https://detection.studio/docs/data-quality/field-mapping#mappings-from-your-field-list) after each upgrade. Diff it against the committed copy and run the [missing-fields script](https://detection.studio/docs/data-quality/field-mapping#one-rule-three-schemas) in CI. For syslog appliances, [parser drift](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances) shows up as a parsed field going empty while the source still sends at its usual rate, which the empty-share search catches even though the events-per-hour search reports nothing wrong.

## Proving the whole path

Event baselines don't show that a rule fires and the alert reaches someone. A canary command on a test host times the path from collection to alert.

- [Detection health](https://detection.studio/docs/health): The canary procedure on managed platforms.

## References

- [Anton Chuvakin: Why is Threat Detection Hard? (2020)](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
