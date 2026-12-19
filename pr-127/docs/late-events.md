# Late events

> Scheduled rules pick their window by event time, so events that arrive late fall outside every search. Each SIEM has a fix.

Source: https://detection.studio/docs/late-events

> [!TIP] Do this
> Measure the lag of each source before you pick a schedule, then make every scheduled rule choose its window by arrival time. The table below gives the field and setting for each SIEM.

Every event carries two times, when it happened on the host and when the SIEM stored it. A forwarder outage, a laptop off the VPN or a backed-up collector can put hours between the two. Your scheduled rules pick their window by the first time, so an event that arrives after its window was searched falls into a gap, and you won't get an error, health check or empty-result warning about it.

## The gap in one diagram

The diagram uses Splunk's names, `_time` for the event and `_indextime` for its arrival, but every SIEM below has the same pair. The search runs every 15 minutes over the last 15 minutes of event time. Event B happened at 10:08 and arrived at 10:37, after the 10:15 run had already searched 10:08 and before any later run would look that far back.

<IngestLagDiagram />

Switch the diagram to the arrival-time window and you'll see the 10:45 run catch B. That switch is the fix, and on most platforms it's one setting. A look-back much longer than the schedule catches late events only up to the extra length, and on-time events then alert on several runs unless the SIEM suppresses duplicates.

> [!FIELD] Elastic detection-rules, 2026
> Of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) in December 2026, 2,082 set `timestamp_override = "event.ingested"`. Elastic's own content picks its window by arrival time.

## Arrival time per SIEM

| SIEM | Event time | Arrival time | Fix |
|---|---|---|---|
| Splunk | `_time` | `_indextime` | [`_index_earliest` in a pipeline](https://detection.studio/docs/splunk#search-by-index-time) |
| Elastic Security | `@timestamp` | `event.ingested` | [Timestamp override](https://detection.studio/docs/elastic/tuning#interval-and-look-back) |
| Microsoft Sentinel | `TimeGenerated` | `ingestion_time()` | [A wider period with an ingestion filter](https://detection.studio/docs/sentinel#schedule-and-late-events) |
| CrowdStrike Next-Gen SIEM | `@timestamp` | `@ingesttimestamp` | [`use_ingest_time` or a longer lookback](https://detection.studio/docs/crowdstrike#deploying-as-correlation-rules) |
| Grafana Loki | line timestamp | none the ruler can use | [A wider range in the expression](https://detection.studio/docs/loki#alerting-from-the-ruler) |

You should measure lag before you choose a value, as one slow source sets the window for every rule that reads it. The [Splunk](https://detection.studio/docs/splunk#measure-lag) and [Sentinel](https://detection.studio/docs/sentinel#schedule-and-late-events) pages each have a query that reports the 95th percentile and worst lag per source, and one of them belongs in a daily report. A worst value that jumps from minutes to hours is usually the first sign that a forwarder stopped and then caught up.

Elastic's timestamp override has a fallback you should know about. When a document has no `event.ingested`, the rule searches it by `@timestamp` instead, so a source whose ingest path doesn't set the field slips back into the event-time gap without any warning. Check each data stream for documents missing `event.ingested` before you trust the override, and expect an empty result.

```esql [Hand-written: ES|QL]
FROM logs-*
| WHERE event.ingested IS NULL
| STATS docs = COUNT(*) BY data_stream.dataset
```

If a source's `@timestamp` is unreliable, Elastic's **Do not use @timestamp as a fallback timestamp field** option makes the rule skip those documents, which turns the gap into a missing-field problem your coverage report can see.

## Timestamps in the future

An arrival-time window has no ceiling on how late an event can be, but it can't help an event stamped in the future. That event sits outside every event-time filter until real time catches up, so it alerts hours late or, with a narrow event-time bound, not at all. Negative lag in the measurement query, often a whole number of hours, usually means a timestamp parsed in the wrong time zone, as with RFC 3164 syslog lines that carry no zone. Fix the parsing for that source rather than widen rules around it. An attacker who changes a host's clock produces the same effect on purpose, which [time tampering](https://detection.studio/docs/deeper/time-tampering) covers.

## References

- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Elastic: Common rule settings](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [Elastic: Troubleshoot ingestion pipeline delay](https://github.com/elastic/docs-content/blob/main/troubleshoot/security/detection-rules.md)
- [Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021)](https://techcommunity.microsoft.com/t5/azure-sentinel/handling-ingestion-delay-in-azure-sentinel-scheduled-alert-rules/ba-p/2052851)
