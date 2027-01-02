---
icon: clock
title: Time and missing events
description: Pick the time field a scheduled rule filters on, size its look-back against measured lag, and catch events stamped in the future or not sent at all.
---

Your scheduled search can finish without an error and still miss an event that arrived a few minutes late. To choose how far back to search, measure how long events take to reach your SIEM. Future timestamps and gaps in what a source sends need separate checks.

## Late events

Look at event B in the diagram. Splunk records when the event happened on the host in `_time` and when it reached the index in `_indextime`. The search runs every 15 minutes and checks the last 15 minutes of event time.

Event B happened at 10:08. The 10:15 search was the one that should have found it, but the event didn't arrive until 10:37, by which time the search had moved on to the next window.

<IngestLagDiagram />

Switch the diagram to arrival time. The 10:45 run now finds B because it looks for events that reached the SIEM during the last 15 minutes. On most platforms you can change which time the search uses with one setting.

You could also keep event time and look further back on each run. The overlap gives late events another chance to appear, though you can still miss one if the delay exceeds that overlap. An event that arrived promptly can trigger several alerts unless the SIEM suppresses duplicates.

To see which approach Elastic uses, look at the timestamp setting in its published rules. In December 2026, 2,082 of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) set `timestamp_override = "event.ingested"`.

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

## Lag against the look-back

Before you set a schedule, measure the lag for each source the rule reads and allow for the slowest. The [Splunk](/docs/splunk#measure-lag) and [Sentinel](/docs/sentinel#schedule-and-late-events) queries give you the 95th percentile and worst lag for each source. If the worst lag jumps from minutes to hours, it usually means a forwarder stopped and then caught up.

| Sourcetype | Lag, p95 | Shortest rule look-back | Result |
| --- | --- | --- | --- |
| `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | 2 min | 15 min | covered |
| `aws:cloudtrail` | 12 min | 10 min | **events missed** |
| `OktaIM2:log` | 3 min | 5 min | covered |

<ScheduleExplorer />

A rule that searches the last 10 minutes of event time misses every CloudTrail event that arrives 12 minutes late. The first search below records the shortest look-back of the scheduled searches that name each sourcetype. The second compares it with the measured lag. Save the second as a daily alert that fires on any row.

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

## Timestamps in the future

If an event appears to have arrived before it happened, start by checking how the timestamp was parsed. Negative lag of a whole number of hours often points to a time zone error, particularly with RFC 3164 syslog lines that omit the zone.

Check the other time filters too. Even if you select the record by arrival time, a second condition that compares the event timestamp with the current time can keep it out of the results for hours or cause you to miss it altogether. Correct the parsing before relying on the rule. A deliberate change to the host's clock can produce a similar result, as [time tampering](/docs/deeper/time-tampering) explains.

## Duplicate alerts

A look-back longer than the schedule can search the same on-time event more than once. Elastic Security's [alert suppression](/docs/elastic#alert-suppression) groups repeated matches by up to five fields and keeps one alert with a count.

## Missing events

A rule can't match an event that a host or service didn't send. Absence needs its own detections, each tied to a source you expect to hear from.

| Absence | Page |
| --- | --- |
| A host that stops sending logs | [Silent hosts](/docs/deeper/silent-hosts) |
| A source whose volume or field population drops | [Data quality](/docs/data-quality/validation) |
| A managed platform's pipeline from sensor to alert | [Detection health](/docs/health) |
| A CloudTrail trail stopped or narrowed | [CloudTrail and GuardDuty tampering](/docs/deeper/cloudtrail-stopped) |
| A clock wound back so events fall outside every window | [Time tampering](/docs/deeper/time-tampering) |

On Elastic, an EQL rule can also fire when an expected event does not arrive, as the [rule types table](/docs/elastic#rule-types) shows.

## References

- [Splunk: Time modifiers (_index_earliest)](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/time-format-variables-and-modifiers/time-modifiers)
- [Elastic: Common rule settings](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md)
- [Elastic: Troubleshoot ingestion pipeline delay](https://github.com/elastic/docs-content/blob/main/troubleshoot/security/detection-rules.md)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021)](https://techcommunity.microsoft.com/t5/azure-sentinel/handling-ingestion-delay-in-azure-sentinel-scheduled-alert-rules/ba-p/2052851)
