---
icon: clock
title: Late events
description: Scheduled searches filter on _time, which records when an event happened. An event that arrives after its time window has already been searched is never checked by any run.
---

Every event in Splunk carries two timestamps. `_time` records when the event happened on the source host, and `_indextime` records when Splunk indexed it. Most of the time the two are close together, but a forwarder outage, a laptop that is off the VPN or a backed-up queue can put hours between them. Scheduled detection searches filter on `_time` by default, and that choice creates a gap that no alert or error will tell you about.

<IngestLagDiagram />

The diagram shows a search scheduled every 15 minutes over `earliest=-15m`. Each run checks the previous 15 minutes of `_time`, so every window is searched exactly once. Event B happened at 10:08 but only arrived at 10:37. By then the 10:15 run had already searched the window that contains 10:08, and every later run only searches newer windows, so no run ever checks event B. The rule would have matched it, but the event fell between searches.

## Search by index time instead

The fix is to choose the window by arrival rather than by occurrence. The `_index_earliest` and `_index_latest` modifiers filter on `_indextime`, so each run sees every event that arrived since the previous run, however old the event itself is. The pipeline below adds those modifiers to the converted rule, along with an `index_lag_seconds` field that shows how late each match was.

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

The three time settings work together, and each value has a specific reason behind it.

| Setting | Value | Why |
|---|---|---|
| `_index_earliest` | `-15m@m` | It matches the schedule, so every arrival is searched exactly once. |
| `_index_latest` | `@m` | It snaps to the minute, so consecutive runs neither overlap nor leave a gap. |
| `earliest` | `-24h` | Splunk still prunes buckets by `_time`, so this sets how late an event can be and still be found. |

> [!WARNING] Keep earliest wide
> The `earliest` setting still matters when you search by index time. Without a wide value, Splunk skips the buckets that hold late events before it ever checks `_indextime`, and the late events are missed again.

## Measure your lag before choosing the window

The right value for `earliest` depends on how late your data actually arrives, and that differs from one source to the next, because each one reaches Splunk by a different path. Measure the lag before you pick numbers. The search below uses `tstats`, which reads `_indextime` from the index files rather than from raw events, so it covers a day of every index in seconds.

```spl [Lag by sourcetype]
| tstats max(_indextime) as indextime where index=* earliest=-24h
    by index, sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) as p95 max(lag) as worst by index, sourcetype
| sort - p95
```

The `span` goes on `_time` because `tstats` can aggregate `_indextime` but cannot bin it. Each row in the first stage is the slowest event in its second, so the resulting `p95` leans high, which is the safe side when you are choosing a window. The search uses the 95th percentile rather than the average because an average hides a single stuck forwarder behind many punctual ones.

If `p95` for a source is longer than your schedule interval, searches on `_time` are already missing events from it, and that source needs an index-time window.

## References

- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: Default fields (_indextime)](https://docs.splunk.com/Documentation/Splunk/latest/Knowledge/Usedefaultfields)
- [Splunk: tstats](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats)
- [Splunk Community: Determining logging lag with tstats](https://community.splunk.com/t5/Splunk-Search/Determining-Logging-Lag-and-Device-Feed-Monitoring/m-p/58372)
- [Splunk: savedsearches.conf](https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
