---
icon: splunk
title: Splunk
description: Map your sourcetypes, convert with the right pipeline, schedule by index time and ship savedsearches.conf with per-host throttling.
badges: ["windows / security", "windows / process_creation", "savedsearches"]
---

Splunk will run almost any search you hand it. A converted rule with no index, a field name in the wrong case or a window that skips late events still runs, still returns zero rows, and looks exactly like a rule that is working. That's the main risk when you bring Sigma into Splunk, so this page follows one rule through the order you meet the problems in production: how your Windows data is named, which pipeline converts it, how the search is scheduled, and how it ships as an alert.

> [!TIP] Do this
> 1. Run `| tstats count where index=* by index, source, sourcetype` and write down how your Windows and Sysmon data arrive.
> 2. Convert with the pipeline that matches that collection, and start every search with a per-category macro such as `` `sigma_process_creation` `` that holds the index and sourcetype.
> 3. Schedule with `dispatch.index_earliest` and a wide `dispatch.earliest_time`, after measuring lag with `tstats`.
> 4. Ship `savedsearches.conf` from a CI merge step that adds the schedule and throttles on `dest,user`.

## Windows data in Splunk

Before converting anything, find out what your forwarders send. The [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742) extracts the event number as `EventCode`, while every Sigma rule says `EventID`, so a converted rule finds nothing on add-on data until a pipeline or a field alias bridges the two. The `source` also changes with each input's `renderXml` setting, and most estates contain both styles because different teams built the forwarders.

| Input | `source` | Notes |
|---|---|---|
| Classic (`renderXml = false`) | `WinEventLog:Security` | What the `splunk_windows` pipeline expects. |
| XML (`renderXml = true`) | `XmlWinEventLog:Security` | Pipelines that hard-code `WinEventLog:` miss it. |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Rendered as XML. Field names match Sigma's. |

Switch the targets on the rule below and you'll see that only `splunk_windows` rewrites `EventID` and adds a source. You can put the `source` names you found with `tstats` into your own pipeline, the same way ESCU's [`wineventlog_security` macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml) matches both the classic and the XML name.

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

Two search-time habits explain most empty results after that. Field names are case-sensitive and values aren't, so `CommandLine="*urlcache*"` matches `URLCACHE` while `commandline=...` matches nothing, and the case of the field name is the first thing to check when a rule goes silent. Leading wildcards such as `Image="*\\certutil.exe"`, which is exactly what Sigma's `endswith` produces, can't use the index lexicon, so Splunk reads every event in the window. [Hunting and tuning](/docs/splunk/tuning) shows how `tstats` on an accelerated data model avoids that scan.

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
| `windows-audit` | `EventID=4688`, `Image` becomes `NewProcessName` | Security 4688 only. No `OriginalFileName` exists there, so that branch can't match. |
| `splunk_cim` | `Processes.*` data model fields | You search accelerated [CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) (Common Information Model) data with `tstats`. |

You're better off with `sysmon` for raw searches and `splunk_cim` for anything that runs often, as the data model also covers every EDR (endpoint detection and response) product that feeds it. The [pipelines page](/docs/pipelines) explains how to stack your own pipeline on top of these.

## One macro per log source

None of these conversions names an index. Without `index=` or `sourcetype=`, Splunk searches the default indexes of the role that owns the search, which is slow and often the wrong data. Hard-coding the index into each rule is a mistake, because the day the EDR team moves process data to a new index, every rule needs a change. ESCU solves this with one macro per data source, such as [`wineventlog_security`](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml) and `sysmon`, and every detection starts with its macro. The pipeline below does the same for Sigma by starting each search with a macro named after the rule's log source.

```sigma live targets="splunk@sysmon,splunk"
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
```yaml pipeline focus="9"
name: Sigma log source macros
priority: 100
allowed_backends:
  - splunk
postprocessing:
  - id: logsource_macro
    type: template
    template: |-
      `sigma_{{ rule.logsource.category or rule.logsource.service }}` {{ query }}
```

The macro itself lives in the app's `macros.conf`, one stanza per Sigma category or service, so the index and sourcetype are set in one place that the data owners can review.

```ini [Hand-written: macros.conf]
[sigma_process_creation]
definition = index=edr source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"

[sigma_security]
definition = index=wineventlog (source="WinEventLog:Security" OR source="XmlWinEventLog:Security")
```

A rule whose category has no macro yet fails with an unknown macro error the first time it runs, which is far better than a search that reads the default indexes without complaint.

The rule itself only knows `-urlcache`. The [LOLBAS entry for certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/) also lists `-verifyctl` and `-URL`, and SigmaHQ's [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) matches all three, so copy that flag list before you ship it.

## Search by index time

Every event has `_time`, when it happened, and `_indextime`, when Splunk indexed it, and a scheduled search over `_time` misses an event that arrives after its window was searched. [Late events](/docs/late-events) shows the gap. The `_index_earliest` and `_index_latest` modifiers pick the window by arrival instead, so each run sees each event that arrived since the previous run, however old its timestamp. The [pipeline](/docs/pipelines) below adds them to every converted search, along with an `index_lag_seconds` field that tells you how late the event was.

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

ESCU (Enterprise Security Content Update) takes the other route. Its [default TTP (tactics, techniques and procedures) schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml) runs hourly over `-70m@m` to `-10m@m`, which absorbs ten minutes of lag and no more, so an event that arrives later still falls between runs. You should prefer the index-time window, as it has no such ceiling. Neither approach helps an event stamped in the future, so you'll need to fix timestamp parsing for any source that shows negative lag.

## Measure lag

You should measure lag per source before you choose `earliest`, as the right value depends on your worst forwarder rather than your average one. `tstats` reads `_indextime` from the index files, so this search covers a day of every index in seconds.

```spl [Lag by sourcetype]
| tstats max(_indextime) as indextime where index=* earliest=-24h
    by index, sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) as p95 max(lag) as worst by index, sourcetype
| sort - p95
```

The `span` goes on `_time` because `tstats` can't bin `_indextime`. If `p95` for a source is longer than your schedule interval, searches by `_time` are already missing its events. This works best as a daily report, since a `worst` value that jumps from minutes to hours is usually the first sign that a forwarder stopped and then caught up.

## Ship as savedsearches.conf

Once the search is right, ship it inside an app rather than pasting it into the UI. The backend's `savedsearches` format writes one stanza per rule, named after the rule's title, and appends a counter when two rules share a title so Splunk doesn't merge their stanzas. This is the output of `sigma convert -t splunk -f savedsearches --without-pipeline` for a short certutil rule.

```ini [sigma-cli output, savedsearches format]
[default]
dispatch.earliest_time = -30d
dispatch.latest_time = now

[Certutil download]
description = Certutil fetching a file from a URL.
search = Image="*\\certutil.exe" CommandLine="*urlcache*"
```

The `[default]` window of 30 days suits a one-off backfill and nothing else. You can change it with `-O min_time=-20m -O max_time=-5m`, but the command line can't set a cron schedule, throttling or a risk action. Pipelines don't help either, because a postprocessing template in this format receives the whole stanza rather than the search, so the macro pipeline above writes its macro on a line of its own above the stanza, and the index-time template does the same.

## Merge settings in CI

You're better off skipping the `savedsearches` format and building the file in a short Python step that calls pySigma directly. It converts each rule with the default format, where the macro pipeline above (saved as `macro.yml`) works, and merges the search with Splunk settings from a `splunk.yml` file kept next to the rules. Defaults apply to every rule, and a rule's ID overrides any of them. The index-time window moves out of the search and into `dispatch.index_earliest` and `dispatch.index_latest`, which [`savedsearches.conf`](https://github.com/splunk/vscode-extension-splunk/blob/master/spec_files/8.2/savedsearches.conf.spec) accepts for exactly this.

```yaml [splunk.yml]
default:
  cron_schedule: '*/15 * * * *'
  dispatch.earliest_time: -24h
  dispatch.latest_time: now
  dispatch.index_earliest: -15m@m
  dispatch.index_latest: '@m'
  alert.digest_mode: 0
  alert.suppress: 1
  alert.suppress.period: 1h
  alert.suppress.fields: dest,user
0b7c9d4e-2f1a-4c3b-8e5d-6a7f8b9c0d1e:  # Certutil download
  alert.suppress.period: 4h
```

```python [merge.py]
"""Convert rules/ for Splunk and merge each rule with its settings from splunk.yml.

    python3 merge.py rules/*.yml > savedsearches.conf
"""
import sys
import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingPipeline

macros = ProcessingPipeline.from_yaml(open("macro.yml").read())
backend = SplunkBackend(sysmon_pipeline() + macros)
settings = yaml.safe_load(open("splunk.yml"))

for rule in SigmaCollection.load_ruleset(sys.argv[1:]).rules:
    conf = {
        "description": rule.description,
        "search": backend.convert_rule(rule)[0],
        "enableSched": 1,
        "counttype": "number of events",
        "relation": "greater than",
        "quantity": 0,
        **settings["default"],
        **settings.get(str(rule.id), {}),
    }
    print(f"[{rule.title}]")
    for key, value in conf.items():
        print(f"{key} = {value}")
    print()
```

This is the first stanza that `python3 merge.py rules/*.yml` writes for the certutil rule, with its four-hour throttle from the override.

```ini [merge.py output]
[Certutil download]
description = Certutil fetching a file from a URL.
search = `sigma_process_creation` EventID=1 (Image="*\\certutil.exe" OR OriginalFileName="CertUtil.exe") (CommandLine="*-urlcache*" OR CommandLine="*/urlcache*" OR CommandLine="*–urlcache*" OR CommandLine="*—urlcache*" OR CommandLine="*―urlcache*")
enableSched = 1
counttype = number of events
relation = greater than
quantity = 0
cron_schedule = */15 * * * *
dispatch.earliest_time = -24h
dispatch.latest_time = now
dispatch.index_earliest = -15m@m
dispatch.index_latest = @m
alert.digest_mode = 0
alert.suppress = 1
alert.suppress.period = 4h
alert.suppress.fields = dest,user
```

The script runs in the same job as the [CI](/docs/ci) conversion check, and the job fails if `merge.py` raises, so a rule that stops converting doesn't reach the app. Splunk merges stanzas that share a name, so the job should also fail when two rules share a title.

> [!TIP] Spread the quarter-hour pile-up
> Two hundred converted rules on `*/15 * * * *` all start at :00, :15, :30 and :45, and the scheduler skips whatever it can't fit. Don't stagger them by hand with crons such as `3-59/15`, as the [spec](https://github.com/splunk/vscode-extension-splunk/blob/master/spec_files/8.2/savedsearches.conf.spec) says `allow_skew` can then only move the second a search starts. Add `allow_skew: 5m` to the `default` block in `splunk.yml` instead. The skew for each search stays constant between runs, so a rule's 15-minute index-time windows still line up end to end. Splunk's own [schedule windows vs. skewing](https://www.splunk.com/en_us/blog/platform/schedule-windows-vs-skewing.html) post prefers `schedule_window` for searches that can start late, and the spec notes it can't be combined with a raised `schedule_priority`.

## Throttle per host

A rule that keeps matching the same host every 15 minutes trains your analysts to ignore it, which is why the `splunk.yml` defaults above throttle per entity.

```ini [savedsearches.conf]
alert.digest_mode = 0
alert.suppress = 1
alert.suppress.period = 1h
alert.suppress.fields = dest,user
```

Splunk raises one alert per `dest` and `user` pair, then stays silent about that pair for an hour. Per-result throttling needs `alert.digest_mode = 0`, because in the default digest mode Splunk treats each run's results as a single alert. Leaving `alert.suppress.fields` empty throttles the whole search instead, so the first host to match silences every other compromised host for the full period, which is the opposite of what you want during an outbreak. If you run Enterprise Security with [risk-based alerting](/docs/splunk/tuning#risk-based-alerting), throttle the risk incident rule rather than the rules that feed it.

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
- [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742)
- [Splunk ESCU: wineventlog_security macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml)
- [Splunk: savedsearches.conf spec (8.2)](https://github.com/splunk/vscode-extension-splunk/blob/master/spec_files/8.2/savedsearches.conf.spec)
- [Splunk: Throttle alerts](https://docs.splunk.com/Documentation/Splunk/latest/Alert/ThrottleAlerts)
- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: tstats](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats)
- [Splunk contentctl: ESCU default TTP schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml)
- [LOLBAS: Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)
- [SigmaHQ: Suspicious Download Via Certutil.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml)
- [Sophos X-Ops: RDP queries for investigation](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation)
- [Event 4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Splunk: Schedule windows vs. skewing](https://www.splunk.com/en_us/blog/platform/schedule-windows-vs-skewing.html)
- [Splunk: Are you skipping? Please read](https://www.splunk.com/en_us/blog/tips-and-tricks/are-you-skipping-please-read.html?locale=en_us)
- [ASD's ACSC: Best practices for event logging and threat detection](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/best-practices-for-event-logging-and-threat-detection)
