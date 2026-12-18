---
title: Late events
description: Scheduled searches filter on _time, when the event happened. Events that arrive after their window closes are never searched.
---

Every event has two clocks. `_time` is when it happened. `_indextime` is when Splunk wrote it. A forwarder outage, a laptop off VPN or a backed-up queue pulls them apart.

<IngestLagDiagram />

A search scheduled every 15 minutes over `earliest=-15m` checks each 15 minutes of `_time` exactly once. Event B happened at 10:08 and arrived at 10:37. By then, its window had been searched and closed. No run will ever look at it again.

## Fix: search by index time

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
```yaml pipeline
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

Run this before you pick numbers. Use the 95th percentile, not the average.

```spl [Lag by sourcetype]
index=* earliest=-24h
| eval lag=_indextime-_time
| stats perc95(lag) as p95 max(lag) as worst count by index, sourcetype
| sort - p95
```

If `p95` is over your schedule interval, `_time` windows are already missing detections.

## References

- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: Default fields (_indextime)](https://docs.splunk.com/Documentation/Splunk/latest/Knowledge/Usedefaultfields)
- [Splunk: savedsearches.conf](https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
