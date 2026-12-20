---
icon: stream
title: Check fields and sources
description: Confirm each log source arrives with the fields your rules name, catch events that arrive late, and alert when a source drops, lags or loses a field.
---

A rule that names a field the index doesn't hold, or reads a source that stopped arriving, still converts and runs. It then matches nothing. The diagram follows one Sysmon event to an Elastic rule and marks the two places it breaks with no error.

<Flow title="One Sysmon event on its way to a rule" :steps="[
  { label: 'Sysmon event 1', sub: 'field User', group: 'Windows host' },
  { label: 'Elastic Agent', sub: 'reads the event log', group: 'Windows host', etl: ['extract'] },
  { label: 'Logstash', sub: 'queues during an outage, lag builds here', via: 'Beats', etl: ['buffer'] },
  { label: 'Ingest pipeline', sub: 'User becomes user.name and user.domain', etl: ['transform'] },
  { label: 'logs-* index', sub: 'event.ingested stamped', etl: ['load'] },
  { label: 'Detection rule', sub: 'every 5 minutes', via: 'scheduled search', accent: true },
]" />

## One rule, three schemas

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="8-10"
title: certutil downloads a file
id: 6b0d5c1e-2f4a-4c8e-9a71-0d3e5b8c2f10
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: 'urlcache'
    User: 'CONTOSO\svc-deploy'
  condition: selection
level: medium
```

The ES|QL query compares `user.name` with `contoso\svc-deploy`, but the ingest pipeline in the diagram moved `CONTOSO` into `user.domain`, so the clause matches no event. `microsoft_xdr` splits the same value into `AccountName` and `AccountDomain`, and Splunk keeps `User` only if the Sysmon add-on keeps Sysmon's names.

`sigma analyze fields` lists the fields each target's query reads after the pipeline.

```text [sigma-cli 4.2 output]
$ sigma analyze fields -t splunk rules/
CommandLine
Image
User
$ sigma analyze fields -t esql -p ecs_windows rules/
`process.command_line`
`process.executable`
`user.name`
$ sigma analyze fields -t kusto -p microsoft_xdr rules/
AccountDomain
AccountName
FolderPath
ProcessCommandLine
```

This script prints every rule field that no `logs-*` index maps. Run it in CI after each pipeline change and after each agent or integration upgrade.

```bash [scripts/missing-fields.sh]
fields=$(sigma analyze fields -t esql -p ecs_windows rules/ 2>/dev/null | tr -d '`' | sort)
curl -s -H "Authorization: ApiKey $ES_API_KEY" \
  "$ES_URL/logs-*/_field_caps?fields=$(echo "$fields" | paste -sd, -)" \
  | jq -r '.fields | keys[]' | sort > mapped.txt
comm -23 <(echo "$fields") mapped.txt
```

A mapped field can still be empty on every event, which the empty-share query in the next section catches. The [unknown-field guard](/docs/pipelines#failing-on-unknown-fields) stops a rule with an unmapped field at conversion.

## A baseline per source

| Source | Events per hour | Lag, p95 | Fields to check | Rules reading it |
| --- | --- | --- | --- | --- |
| Sysmon, servers | 180,000 to 260,000 | 2 min | `CommandLine`, `ParentImage` | 140 |
| Windows Security, DCs | 40,000 to 90,000 | 4 min | `TargetUserName`, `IpAddress` | 35 |
| CloudTrail, all accounts | 6,000 to 20,000 | 12 min | `userIdentity.arn` | 60 |
| Okta System Log | 2,000 to 9,000 | 3 min | `actor.alternateId` | 18 |

A CloudTrail delay past 15 minutes blinds 60 rules at once. A Sysmon parser change that empties `CommandLine` blinds 140. These two hand-written Splunk searches fill the first and fourth columns from a normal week.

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

A source missing from the first search takes its techniques out of the [coverage count](/docs/principles/collection). For single hosts that stopped sending, [silent hosts](/docs/deeper/silent-hosts#hosts-that-stopped-sending) has a query per SIEM.

## Late events

Every event carries two times, when it happened on the host and when the SIEM stored it. Scheduled rules pick their window by the first, so an event that arrives after its window was searched falls into a gap, with no error or warning. The diagram uses Splunk's `_time` and `_indextime`. The search runs every 15 minutes over the last 15 minutes of event time. Event B happened at 10:08 but arrived at 10:37, after the 10:15 run had already searched 10:08.

<IngestLagDiagram />

Switch the diagram to the arrival-time window and the 10:45 run catches B. On most platforms that's one setting. A look-back longer than the schedule catches late events only up to the extra length, and on-time events then alert on several runs unless the SIEM suppresses duplicates. Elastic's own content picks arrival time: in December 2026, 2,082 of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) set `timestamp_override = "event.ingested"`.

| SIEM | Event time | Arrival time | Fix |
|---|---|---|---|
| Splunk | `_time` | `_indextime` | [`_index_earliest` in a pipeline](/docs/splunk#search-by-index-time) |
| Elastic Security | `@timestamp` | `event.ingested` | [Timestamp override](/docs/elastic#interval-and-look-back) |
| Microsoft Sentinel | `TimeGenerated` | `ingestion_time()` | [A wider period with an ingestion filter](/docs/sentinel#schedule-and-late-events) |
| CrowdStrike Next-Gen SIEM | `@timestamp` | `@ingesttimestamp` | [`use_ingest_time` or a longer lookback](/docs/crowdstrike#deploying-as-correlation-rules) |
| Grafana Loki | line timestamp | none the ruler can use | [A wider range in the expression](/docs/loki#alerting-from-the-ruler) |

Elastic's override falls back to `@timestamp` when a document has no `event.ingested`, so a source whose ingest path doesn't set the field drops back into the gap without a warning. Expect this query to return nothing. If a source's `@timestamp` is unreliable, the rule option **Do not use @timestamp as a fallback timestamp field** skips those documents instead.

```esql [Hand-written: ES|QL]
FROM logs-*
| WHERE event.ingested IS NULL
| STATS docs = COUNT(*) BY data_stream.dataset
```

### Lag against the look-back

One slow source sets the window for every rule that reads it, so measure lag before you choose a schedule. The [Splunk](/docs/splunk#measure-lag) and [Sentinel](/docs/sentinel#schedule-and-late-events) pages each have a query for the 95th percentile and worst lag per source. A worst value that jumps from minutes to hours usually means a forwarder stopped and then caught up.

| Sourcetype | Lag, p95 | Shortest rule look-back | Result |
| --- | --- | --- | --- |
| `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | 2 min | 15 min | covered |
| `aws:cloudtrail` | 12 min | 10 min | **events missed** |
| `OktaIM2:log` | 3 min | 5 min | covered |

A rule that searches the last 10 minutes of event time misses every CloudTrail event that arrives 12 minutes late. The first search below records the shortest look-back of the scheduled searches that name each sourcetype, and the second compares it with the measured lag. Save the second as a daily alert that fires on any row.

```spl [Shortest look-back per sourcetype]
| rest /servicesNS/-/-/saved/searches splunk_server=local
| search is_scheduled=1 disabled=0
| rex field=search max_match=10 "sourcetype=\"?(?<sourcetype>[^\"\s)]+)"
| mvexpand sourcetype
| eval lookback_s=now() - relative_time(now(), 'dispatch.earliest_time')
| stats min(lookback_s) AS min_lookback_s BY sourcetype
| outputlookup rule_lookbacks.csv
```

```spl [Sources lagging past their look-back]
| tstats max(_indextime) AS indextime WHERE index=* earliest=-24h BY sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) AS p95_lag BY sourcetype
| lookup rule_lookbacks.csv sourcetype OUTPUT min_lookback_s
| where p95_lag > min_lookback_s
```

### Timestamps in the future

An arrival-time window can't help an event stamped in the future, which stays outside every event-time filter until real time catches up. It alerts hours late or not at all. Negative lag, often a whole number of hours, usually means a timestamp parsed in the wrong time zone, as with RFC 3164 syslog lines that carry no zone, so fix the parsing for that source before you trust its rules. An attacker who changes a host's clock does the same on purpose, which [time tampering](/docs/deeper/time-tampering) covers.

## A canary on a managed platform

CrowdStrike, Defender and SentinelOne don't expose their pipeline. You time the delay from outside. Deploy this rule as a detection.

```sigma live targets="kusto@microsoft_xdr,log_scale@crowdstrike_falcon,splunk" focus="7-9"
title: Detection canary command
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\cmd.exe'
    CommandLine|contains: 'dstudio-canary-'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "The 09:00 scheduled canary on the test host", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c echo dstudio-canary-daily", "Computer": "CANARY-WIN01.contoso.com"},
  {"_expect": false, "_note": "An ordinary echo from a build script", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c echo build finished", "Computer": "BUILD07.contoso.com"}
]
```

Run this once, as an administrator, on a test host. The time from the 09:00 run to the alert covers collection, ingestion and the rule schedule. An attacker's command would see the same delay.

```bat
schtasks /create /tn "dstudio-canary" /sc daily /st 09:00 /ru SYSTEM /tr "cmd.exe /c echo dstudio-canary-daily"
```

A canary alert missing by 10:00 means the sensor, the vendor's ingestion or the rule is down.

## References

- [pySigma: processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Sigma specification: process_creation log source](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Elasticsearch: field capabilities API](https://www.elastic.co/guide/en/elasticsearch/reference/current/search-field-caps.html)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Elastic: Common rule settings](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [Elastic: Troubleshoot ingestion pipeline delay](https://github.com/elastic/docs-content/blob/main/troubleshoot/security/detection-rules.md)
- [Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021)](https://techcommunity.microsoft.com/t5/azure-sentinel/handling-ingestion-delay-in-azure-sentinel-scheduled-alert-rules/ba-p/2052851)
