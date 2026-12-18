---
icon: splunk
title: Splunk
description: Map your sourcetypes, convert with the right pipeline, schedule by index time and ship savedsearches.conf with per-host throttling.
badges: ["windows / security", "windows / process_creation", "savedsearches"]
---

Splunk will run almost any search you hand it. A converted rule with no index, a field name in the wrong case or a window that skips late events still runs, still returns zero rows, and looks exactly like a rule that is working. That is the main risk when you bring Sigma into Splunk, so this page follows one rule through the order you meet the problems in production: how your Windows data is named, which pipeline converts it, how the search is scheduled, and how it ships as an alert.

> [!TIP] Do this
> 1. Run `| tstats count where index=* by index, source, sourcetype` and write down how your Windows and Sysmon data arrive.
> 2. Convert with the pipeline that matches that collection, and add `index=` in a pipeline so no rule ships without it.
> 3. Schedule with `_index_earliest` and a wide `earliest`, after measuring lag with `tstats`.
> 4. Ship with `sigma convert -t splunk -f savedsearches` and throttle on `dest,user`.

## Windows data in Splunk

Before converting anything, find out what your forwarders send. The [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742) extracts the event number as `EventCode`, while every Sigma rule says `EventID`, so a converted rule finds nothing on add-on data until a pipeline or a field alias bridges the two. The `source` also changes with each input's `renderXml` setting, and most estates I have seen contain both styles because different teams built the forwarders.

| Input | `source` | Notes |
|---|---|---|
| Classic (`renderXml = false`) | `WinEventLog:Security` | What the `splunk_windows` pipeline expects. |
| XML (`renderXml = true`) | `XmlWinEventLog:Security` | Pipelines that hard-code `WinEventLog:` miss it. |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Always XML. Field names match Sigma's. |

Switch the targets on the rule below and you will see that only `splunk_windows` rewrites `EventID` and adds a source. Put the `source` names you found with `tstats` into your own pipeline, the same way ESCU's [`wineventlog_security` macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml) matches both the classic and the XML name.

```sigma live targets="splunk@splunk_windows,splunk@windows-audit,splunk"
title: Failed network logons
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType: 3
  condition: selection
```

Two search-time habits explain most empty results after that. Field names are case-sensitive and values are not, so `CommandLine="*urlcache*"` matches `URLCACHE` while `commandline=...` matches nothing, and the case of the field name is the first thing I check when a rule goes silent. Leading wildcards such as `Image="*\\certutil.exe"`, which is exactly what Sigma's `endswith` produces, cannot use the index lexicon, so Splunk reads every event in the window. [Hunting and tuning](/docs/splunk/tuning) shows how `tstats` on an accelerated data model avoids that scan.

> [!WARNING] NLA turns RDP failures into type 3
> With Network Level Authentication, credentials are checked before the RDP session exists. Sophos X-Ops [notes](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation) that a failed RDP logon then appears as 4625 with `LogonType: 3` rather than 10, so a rule that counts only type 10 failures misses RDP brute force on most modern servers. [Password spraying](/docs/deeper/spraying) covers the counting.

## Pick the pipeline

The same Sigma rule becomes a different search for each way of collecting process starts, and the target menu on this rule lets you compare four of them side by side.

```sigma live targets="splunk,splunk@sysmon,splunk@windows-audit,splunk@splunk_cim"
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

| Pipeline | Adds | Use when |
|---|---|---|
| none | nothing | You alias fields yourself in `props.conf`. |
| `sysmon` | `EventID=1` | Sysmon via the [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709). |
| `windows-audit` | `EventID=4688`, `Image` becomes `NewProcessName` | Security 4688 only. No `OriginalFileName` exists there, so that branch never matches. |
| `splunk_cim` | `Processes.*` data model fields | You search accelerated [CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) (Common Information Model) data with `tstats`. |

My default is `sysmon` for raw searches and `splunk_cim` for anything that runs often, because the data model also covers every EDR (endpoint detection and response) product that feeds it. The [pipelines page](/docs/pipelines) explains how to stack your own pipeline on top of these.

> [!WARNING] The plain conversion has no index
> Without `index=` or `sourcetype=`, Splunk searches the default indexes for the role that owns the search, which is slow and often the wrong data. Add the index in a pipeline so every converted rule gets it, rather than relying on whoever deploys the rule to remember.

The rule itself only knows `-urlcache`. The [LOLBAS entry for certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/) also lists `-verifyctl` and `-URL`, and SigmaHQ's [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) matches all three, so copy that flag list before you ship it.

## Late events

Every event has `_time`, when it happened, and `_indextime`, when Splunk indexed it. A forwarder outage or a laptop off the VPN can put hours between the two, and because scheduled searches pick their window by `_time`, the late events fall into a gap that no error ever reports.

<IngestLagDiagram />

The search runs every 15 minutes over `earliest=-15m`. Event B happened at 10:08 and arrived at 10:37. The 10:15 run had already searched 10:08 before B existed in the index, and every later run only searches newer windows, so no run ever looks at event B.

## Search by index time

The `_index_earliest` and `_index_latest` modifiers pick the window by arrival instead, so each run sees everything that arrived since the previous run, however old its timestamp. The [pipeline](/docs/pipelines) below adds them to every converted search, along with an `index_lag_seconds` field that tells the analyst how late the event was.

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

| Setting | Value | Reason |
|---|---|---|
| `_index_earliest` | `-15m@m` | It matches the schedule, so every arrival is searched once. |
| `_index_latest` | `@m` | It snaps to the minute, so runs neither overlap nor leave a gap. |
| `earliest` | `-24h` | Splunk still prunes buckets by `_time`, so this sets how late an event can be and still be found. Keep it wide. |

> [!FIELD] Elastic detection-rules, 2026
> Of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) in December 2026, 2,082 set `timestamp_override = "event.ingested"`. Elastic picks its window by arrival time, the same idea as `_index_earliest`.

ESCU (Enterprise Security Content Update) takes the other route. Its [default TTP (tactics, techniques and procedures) schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml) runs hourly over `-70m@m` to `-10m@m`, which absorbs ten minutes of lag and no more, so an event that arrives later still falls between runs. I prefer the index-time window because it has no such ceiling. Either way, an event stamped in the future sits outside every window until real time catches up, so fix timestamp parsing for any source that shows negative lag.

## Measure lag

Measure lag per source before you choose `earliest`, because the right value depends on your worst forwarder rather than your average one. `tstats` reads `_indextime` from the index files, so this search covers a day of every index in seconds.

```spl [Lag by sourcetype]
| tstats max(_indextime) as indextime where index=* earliest=-24h
    by index, sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) as p95 max(lag) as worst by index, sourcetype
| sort - p95
```

The `span` goes on `_time` because `tstats` cannot bin `_indextime`. If `p95` for a source is longer than your schedule interval, searches by `_time` are already missing its events. I save this as a daily report, since a `worst` value that jumps from minutes to hours is usually the first sign that a forwarder stopped and then caught up.

## Ship as savedsearches.conf

Once the search is right, ship it inside an app rather than pasting it into the UI. The backend's `savedsearches` format writes one stanza per rule, named after the rule's title, and appends a counter when two rules share a title so Splunk does not merge their stanzas. This is the output of `sigma convert -t splunk -f savedsearches --without-pipeline` for a short certutil rule.

```ini [sigma-cli output, savedsearches format]
[default]
dispatch.earliest_time = -30d
dispatch.latest_time = now

[Certutil download]
description = Certutil fetching a file from a URL.
search = Image="*\\certutil.exe" CommandLine="*urlcache*"
```

The `[default]` window of 30 days suits a one-off backfill and nothing else. You can change it with `-O min_time=-20m -O max_time=-5m`, but the command line cannot set a cron schedule, throttling or a risk action, and a postprocessing template in this format sees the whole stanza rather than the search. Most teams I know solve all of that in one CI step that merges the generated stanzas with a small YAML file of Splunk settings per rule, and that step is also the natural place to prepend the index-time modifiers. The [CI page](/docs/ci) shows the conversion job.

## Throttle per host

A rule that keeps matching the same host every 15 minutes trains analysts to ignore it, so throttle per entity in the same merge step.

```ini [savedsearches.conf]
alert.suppress = 1
alert.suppress.period = 1h
alert.suppress.fields = dest,user
```

Splunk raises one alert per `dest` and `user` pair, then stays silent about that pair for an hour. Leaving `alert.suppress.fields` empty throttles the whole search instead, so the first host to match silences every other compromised host for the full period, which is the opposite of what you want during an outbreak. If you run Enterprise Security with [risk-based alerting](/docs/splunk/tuning#risk-based-alerting), throttle the risk incident rule rather than the rules that feed it.

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
- [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742)
- [Splunk ESCU: wineventlog_security macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml)
- [Splunk: Throttle alerts](https://docs.splunk.com/Documentation/Splunk/latest/Alert/ThrottleAlerts)
- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: tstats](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats)
- [Splunk contentctl: ESCU default TTP schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [LOLBAS: Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)
- [SigmaHQ: Suspicious Download Via Certutil.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml)
- [Sophos X-Ops: RDP queries for investigation](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation)
- [Event 4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
