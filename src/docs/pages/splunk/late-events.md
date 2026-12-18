---
icon: clock
title: Late events
description: Why scheduled searches miss late events, and how index time fixes it.
---

Every event in Splunk carries two timestamps. `_time` records when the event happened on the source host, and `_indextime` records when Splunk indexed it. A forwarder outage, a laptop off the VPN or a backed-up queue can put hours between them. Scheduled detection searches filter on `_time` by default, and that choice creates a gap that no alert or error will report.

<IngestLagDiagram />

The diagram shows a search scheduled every 15 minutes over `earliest=-15m`, so every window of `_time` is searched exactly once. Event B happened at 10:08 but only arrived at 10:37. The 10:15 run had already searched the window that contains 10:08, and every later run only searches newer windows. The rule would have matched event B, but no run ever checked it.

## Search by index time

The fix is to choose the window by arrival rather than by occurrence. The `_index_earliest` and `_index_latest` modifiers filter on `_indextime`, so each run sees every event that arrived since the previous run, however old the event itself is. The [pipeline](/docs/pipelines) below adds those modifiers, along with an `index_lag_seconds` field that shows how late each match was.

```sigma live targets="splunk"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```
```yaml pipeline focus="6-8,13"
name: Splunk index-time window
priority: 100
allowed_backends:
  - splunk
vars:
  earliest: -24h
  index_earliest: -15m@m
  index_latest: '@m'
postprocessing:
  - id: splunk_index_time
    type: simple_template
    template: |-
      earliest={pipeline.vars[earliest]} _index_earliest={pipeline.vars[index_earliest]} _index_latest={pipeline.vars[index_latest]} {query}
      | eval index_lag_seconds=_indextime-_time
      | sort 0 - _indextime
```

The three time settings work together.

| Setting | Value | Why |
|---|---|---|
| `_index_earliest` | `-15m@m` | It matches the schedule, so every arrival is searched exactly once. |
| `_index_latest` | `@m` | It snaps to the minute, so consecutive runs neither overlap nor leave a gap. |
| `earliest` | `-24h` | Splunk still prunes buckets by `_time`, so this sets how late an event can be and still be found. |

> [!WARNING] Keep earliest wide
> The `earliest` setting still matters when you search by index time. Without a wide value, Splunk skips the buckets that hold late events before it ever checks `_indextime`, and the late events are missed again.

Elastic reached the same answer for its own content.

> [!FIELD] Elastic detection-rules, 2026
> Of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) in December 2026, 2,082 set `timestamp_override = "event.ingested"`. Elastic's prebuilt rules therefore pick their window by arrival time, the same idea as `_index_earliest`, and most of them look back 9 minutes on the default 5 minute schedule.

Splunk's own content takes the other route and waits instead.

> [!FIELD] Splunk Threat Research Team, 2021
> ESCU's [default TTP schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml) runs hourly over `earliest_time: -70m@m` and `latest_time: -10m@m`, so each run waits ten minutes for stragglers. That covers a slow queue, but an event more than ten minutes late still falls between runs.

Neither delay helps with the opposite problem, an event that claims to come from the future.

> [!WARNING] Future timestamps are out of range
> A search with no `latest` ends at the moment it runs. An event stamped in the future, from a host with a wrong clock or a time zone parsed wrongly, sits outside every window until real time catches up. If your lag search shows negative lag, fix the timestamp parsing for that source.

## Measuring lag

The right value for `earliest` depends on how late your data arrives, and that differs between sources because each one reaches Splunk by a different path. Measure the lag before you pick numbers. The search below uses `tstats`, which reads `_indextime` from the index files rather than from raw events, so it covers a day of every index in seconds.

```spl [Lag by sourcetype]
| tstats max(_indextime) as indextime where index=* earliest=-24h
    by index, sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) as p95 max(lag) as worst by index, sourcetype
| sort - p95
```

The `span` goes on `_time` because `tstats` can aggregate `_indextime` but cannot bin it. Each row in the first stage is the slowest event in its second, so `p95` leans high, which is the safe side when you choose a window. The 95th percentile also beats an average, which hides a single stuck forwarder behind many punctual ones.

If `p95` for a source is longer than your schedule interval, searches on `_time` are already missing events from it, and that source needs an index-time window.

> [!TIP] Alert on lag itself
> Save the lag search as a daily report. A source whose `worst` value jumps from minutes to hours usually means a forwarder has stopped and caught up, and every `_time` search missed what arrived in between.

## References

- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: Default fields (_indextime)](https://docs.splunk.com/Documentation/Splunk/latest/Knowledge/Usedefaultfields)
- [Splunk: tstats](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats)
- [Splunk Community: Determining logging lag with tstats](https://community.splunk.com/t5/Splunk-Search/Determining-Logging-Lag-and-Device-Feed-Monitoring/m-p/58372)
- [Splunk: savedsearches.conf](https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf)
- [Splunk contentctl: ESCU default TTP schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
