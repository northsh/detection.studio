---
icon: clock
title: Late events
description: Scheduled searches filter on _time, which records when an event happened. An event that arrives after its time window has been searched is never checked.
---

Every event has two timestamps. `_time` records when the event happened, and `_indextime` records when Splunk indexed it. A forwarder outage, a laptop off the VPN or a backed-up queue can put hours between them.

<IngestLagDiagram />

A search scheduled every 15 minutes over `earliest=-15m` checks each 15 minutes of `_time` exactly once. Event B happened at 10:08 but arrived at 10:37. By then the 10:15 run had already searched that window, and later runs only search newer windows, so no run ever checks event B.

## Search by index time instead

`_index_earliest` and `_index_latest` filter on `_indextime`. Each run then sees every event that arrived since the last run, however old.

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

| Setting | Value | Why |
|---|---|---|
| `_index_earliest` | `-15m@m` | Same as the schedule. Every arrival is searched once. |
| `_index_latest` | `@m` | Snap to the minute, so runs don't overlap or gap. |
| `earliest` | `-24h` | Splunk still prunes buckets by `_time`. This is how late you tolerate. |

> [!WARNING] Keep earliest wide
> Without a wide `earliest`, Splunk skips the buckets that hold late events before it ever checks `_indextime`.

## Measure your lag first

Run this before you pick numbers. `tstats` reads `_indextime` from the index files, so it covers a day of every index in seconds instead of reading raw events.

```spl [Lag by sourcetype]
| tstats max(_indextime) as indextime where index=* earliest=-24h
    by index, sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) as p95 max(lag) as worst by index, sourcetype
| sort - p95
```

- `span` goes on `_time`. `_indextime` can be aggregated but not binned.
- Each row is the slowest event in its second, so `p95` leans high. That's the safe side for picking a window.
- Use the 95th percentile rather than the average, because an average hides a single stuck forwarder.

If `p95` is longer than your schedule interval, searches on `_time` are already missing events.

## References

- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: Default fields (_indextime)](https://docs.splunk.com/Documentation/Splunk/latest/Knowledge/Usedefaultfields)
- [Splunk: tstats](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats)
- [Splunk Community: Determining logging lag with tstats](https://community.splunk.com/t5/Splunk-Search/Determining-Logging-Lag-and-Device-Feed-Monitoring/m-p/58372)
- [Splunk: savedsearches.conf](https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
