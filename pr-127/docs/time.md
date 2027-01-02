# Time and missing events

> Pick the time field a scheduled rule filters on, size its look-back against measured lag, and catch events stamped in the future or not sent at all.

Source: https://detection.studio/docs/time

Your scheduled search can finish without an error and still miss an event that arrived a few minutes late. To choose how far back to search, measure how long events take to reach your SIEM. Future timestamps and gaps in what a source sends need separate checks.

## Late events

Look at event B in the diagram. Splunk records when the event happened on the host in `_time` and when it reached the index in `_indextime`. The search runs every 15 minutes and checks the last 15 minutes of event time.

Event B happened at 10:08. By the time it arrived at 10:37, the 10:15 run had already searched that window.

<IngestLagDiagram />

Searching by arrival time catches late events, and on most platforms that's one setting. Switch the diagram to the arrival-time window and the 10:45 run catches B. A look-back longer than the schedule catches them only up to the extra length, and on-time events then alert on several runs unless the SIEM suppresses duplicates. Elastic's own content picks arrival time: in December 2026, 2,082 of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) set `timestamp_override = "event.ingested"`.

| SIEM | Event time | Arrival time | Fix |
|---|---|---|---|
| Splunk | `_time` | `_indextime` | [`_index_earliest` in a pipeline](https://detection.studio/docs/splunk#search-by-index-time) |
| Elastic Security | `@timestamp` | `event.ingested` | [Timestamp override](https://detection.studio/docs/elastic#interval-and-look-back) |
| Microsoft Sentinel | `TimeGenerated` | `ingestion_time()` | [A wider period with an ingestion filter](https://detection.studio/docs/sentinel#schedule-and-late-events) |
| CrowdStrike Next-Gen SIEM | `@timestamp` | `@ingesttimestamp` | [`use_ingest_time` or a longer lookback](https://detection.studio/docs/crowdstrike#deploying-as-correlation-rules) |
| Grafana Loki | line timestamp | none the ruler can use | [A wider range in the expression](https://detection.studio/docs/loki#alerting-from-the-ruler) |

Elastic's override falls back to `@timestamp` when a document has no `event.ingested`, so a source whose ingest path doesn't set the field drops back into the gap without a warning. Expect this query to return nothing. If a source's `@timestamp` is unreliable, the rule option **Do not use @timestamp as a fallback timestamp field** skips those documents instead.

```esql [Hand-written: ES|QL]
FROM logs-*
| WHERE event.ingested IS NULL
| STATS docs = COUNT(*) BY data_stream.dataset
```

## Lag against the look-back

Before you set a schedule, measure the lag for each source the rule reads and allow for the slowest. The [Splunk](https://detection.studio/docs/splunk#measure-lag) and [Sentinel](https://detection.studio/docs/sentinel#schedule-and-late-events) queries give you the 95th percentile and worst lag for each source. If the worst lag jumps from minutes to hours, it usually means a forwarder stopped and then caught up.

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

An arrival-time window can't help an event stamped in the future, which stays outside every event-time filter until real time catches up. It alerts hours late or not at all. Negative lag, often a whole number of hours, usually means a timestamp parsed in the wrong time zone, as with RFC 3164 syslog lines that carry no zone, so fix the parsing for that source before you trust its rules. An attacker who changes a host's clock does the same on purpose, which [time tampering](https://detection.studio/docs/deeper/time-tampering) covers.

## Duplicate alerts

A look-back longer than the schedule searches each on-time event more than once. Elastic Security's [alert suppression](https://detection.studio/docs/elastic#alert-suppression) groups repeated matches by up to five fields and keeps one alert with a count.

## Missing events

A rule can't match an event that a host or service didn't send. Absence needs its own detections, each tied to a source you expect to hear from.

| Absence | Page |
| --- | --- |
| A host that stops sending logs | [Silent hosts](https://detection.studio/docs/deeper/silent-hosts) |
| A source whose volume or field population drops | [Data quality](https://detection.studio/docs/data-quality/validation) |
| A managed platform's pipeline from sensor to alert | [Detection health](https://detection.studio/docs/health) |
| A CloudTrail trail stopped or narrowed | [CloudTrail and GuardDuty tampering](https://detection.studio/docs/deeper/cloudtrail-stopped) |
| A clock wound back so events fall outside every window | [Time tampering](https://detection.studio/docs/deeper/time-tampering) |

On Elastic, an EQL rule can also fire when an expected event does not arrive, as the [rule types table](https://detection.studio/docs/elastic#rule-types) shows.

## References

- [Splunk: Time modifiers (_index_earliest)](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/time-format-variables-and-modifiers/time-modifiers)
- [Elastic: Common rule settings](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md)
- [Elastic: Troubleshoot ingestion pipeline delay](https://github.com/elastic/docs-content/blob/main/troubleshoot/security/detection-rules.md)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021)](https://techcommunity.microsoft.com/t5/azure-sentinel/handling-ingestion-delay-in-azure-sentinel-scheduled-alert-rules/ba-p/2052851)
