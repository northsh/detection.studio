---
icon: splunk
title: Splunk
description: Scope every search to the right data, map Windows fields, and search late events by index time.
badges: ["windows / security", "windows / process_creation"]
---

Splunk runs almost any search you give it. A converted rule with no index, the wrong field name or the wrong time window still runs and returns something, so a broken detection looks healthy. This page follows one rule from pipeline choice to a schedule that catches late events.

> [!TIP] Do this
> 1. Pick the pipeline that matches your collection: `splunk_windows` for add-on Security logs, `sysmon` for Sysmon, `splunk_cim` for accelerated data models.
> 2. Add `index=` to every converted search, in a pipeline so no rule ships without it.
> 3. Measure lag with `tstats`, then schedule with `_index_earliest` and a wide `earliest`.
> 4. Ship with `sigma convert -t splunk -f savedsearches` and throttle on `dest,user`.

## Pick the pipeline

The same Sigma rule becomes a different search for each collection setup. Use the target menu to compare four pipelines.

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
| `splunk_cim` | `Processes.*` data model fields | You search accelerated [CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) data with `tstats`. |

> [!WARNING] The plain conversion has no index
> Without `index=` or `sourcetype=`, Splunk searches the default indexes for your role, which is slow and often the wrong data. Add the index in a pipeline so every converted rule gets it.

The rule only knows `-urlcache`. The [LOLBAS entry for certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/) also lists `-verifyctl` and `-URL`, and SigmaHQ's [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) matches all three. Copy that flag list.

## Search habits

Field names are case-sensitive and values are not. `CommandLine="*urlcache*"` matches `URLCACHE`, while `commandline=...` matches nothing. When a rule returns nothing, check the case of its field names first.

Leading wildcards such as `Image="*\\certutil.exe"` cannot use the index lexicon, so Splunk scans every event in the range. Sigma's `endswith` produces exactly this term. Searching an accelerated data model with `tstats`, as `splunk_cim` does, avoids the scan, and the [Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) gives you `process_name` for an exact match.

## Windows field names

The [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742) extracts the event number as `EventCode`, while Sigma rules use `EventID`. A converted rule finds nothing on add-on data unless a pipeline or a field alias maps the name.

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

Only `splunk_windows` rewrites the field and adds a source. The `source` prefix then depends on each forwarder's input setting.

| Input | `source` | Notes |
|---|---|---|
| Classic (`renderXml = false`) | `WinEventLog:Security` | What `splunk_windows` expects. |
| XML (`renderXml = true`) | `XmlWinEventLog:Security` | Pipelines that hard-code `WinEventLog:` miss it. |
| Sysmon | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Always XML. Field names match Sigma's. |

Run `| tstats count where index=* by source, sourcetype` once and put the names you find in the pipeline. ESCU's [`wineventlog_security` macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml) matches both classic and XML names for the same reason.

## Logon types

`LogonType` on 4624 and 4625 says how the logon happened, and filtering on it turns a noisy logon rule into a useful one.

| `LogonType` | Meaning | Watch for |
|---|---|---|
| 2 | Interactive | Admin logons on servers |
| 3 | Network | [Password spraying](https://attack.mitre.org/techniques/T1110/003/), lateral movement (with 4625) |
| 9 | NewCredentials | `runas /netonly`, [pass-the-hash](https://attack.mitre.org/techniques/T1550/002/) tooling |
| 10 | RemoteInteractive | [RDP](https://attack.mitre.org/techniques/T1021/001/) from unusual sources |

Type 9 is rare in normal use. SigmaHQ's [Overpass the Hash rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_overpass_the_hash.yml) matches 4624 with `LogonType: 9`, `LogonProcessName: seclogo` and `AuthenticationPackageName: Negotiate`, the trace of Mimikatz `sekurlsa::pth`.

> [!WARNING] NLA turns RDP failures into type 3
> With Network Level Authentication, credentials are checked before the RDP session exists. Sophos X-Ops [notes](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation) that a failed RDP logon then appears as 4625 with `LogonType: 3`. Count type 3 failures per source too.

## Late events

Every event has `_time`, when it happened, and `_indextime`, when Splunk indexed it. A forwarder outage or a laptop off the VPN can put hours between them. Scheduled searches filter on `_time` by default, and that leaves a gap no error reports.

<IngestLagDiagram />

The search runs every 15 minutes over `earliest=-15m`. Event B happened at 10:08 and arrived at 10:37. The 10:15 run had already searched 10:08, and later runs only search newer windows, so no run ever checks event B.

## Search by index time

The `_index_earliest` and `_index_latest` modifiers pick the window by arrival, so each run sees everything that arrived since the last one. The [pipeline](/docs/pipelines) below adds them, plus an `index_lag_seconds` field.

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
| `_index_earliest` | `-15m@m` | It matches the schedule, so every arrival is searched once. |
| `_index_latest` | `@m` | It snaps to the minute, so runs neither overlap nor leave a gap. |
| `earliest` | `-24h` | Splunk still prunes buckets by `_time`, so this sets how late an event can be and still be found. Keep it wide. |

> [!FIELD] Elastic detection-rules, 2026
> Of the 2,343 active rules in [elastic/detection-rules](https://github.com/elastic/detection-rules) in December 2026, 2,082 set `timestamp_override = "event.ingested"`. Elastic picks its window by arrival time, the same idea as `_index_earliest`.

ESCU takes the other route. Its [default TTP (tactics, techniques and procedures) schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml) runs hourly over `-70m@m` to `-10m@m`, so an event more than ten minutes late still falls between runs. An event stamped in the future sits outside every window until real time catches up, so fix timestamp parsing for any source with negative lag.

## Measure lag

Measure lag per source before you pick `earliest`. `tstats` reads `_indextime` from the index files, so this covers a day of every index in seconds.

```spl [Lag by sourcetype]
| tstats max(_indextime) as indextime where index=* earliest=-24h
    by index, sourcetype, _time span=1s
| eval lag=indextime-_time
| stats perc95(lag) as p95 max(lag) as worst by index, sourcetype
| sort - p95
```

The `span` goes on `_time` because `tstats` cannot bin `_indextime`. If `p95` for a source exceeds your schedule interval, `_time` searches already miss its events. Save the search as a daily report: a `worst` value that jumps from minutes to hours means a forwarder stopped and caught up.

## Copy the ESCU pattern

Splunk's [Enterprise Security Content Update](https://github.com/splunk/security_content) (ESCU) detections share one shape.

```spl [ESCU pattern]
| tstats `security_content_summariesonly` count min(_time) as firstTime
    from datamodel=Endpoint.Processes
    where Processes.process_name="certutil.exe" Processes.process="*urlcache*"
    by Processes.dest Processes.user Processes.process
| `drop_dm_object_name(Processes)`
| `certutil_download_filter`
```

Each detection ends in its own filter macro, so local allow-lists survive a content update. The summaries-only macro now ships as `false`, so searches also read raw events not yet summarised; [Hunting and tuning](/docs/splunk/tuning) explains the trade. The [`sysmon` macro](https://github.com/splunk/security_content/blob/develop/macros/sysmon.yml) matches both `WinEventLog` and `XmlWinEventLog` sources, because one estate can contain both.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Microsoft [reported](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) that Volt Typhoon relied almost exclusively on living-off-the-land techniques. In December 2026, 25 of the 46 detections in Splunk's [Volt Typhoon analytic story](https://github.com/splunk/security_content/blob/develop/stories/volt_typhoon.yml) searched `Endpoint.Processes`, so without process creation data more than half the story cannot run.

## Throttle per host

Use the `savedsearches` output format so the schedule and alert settings ship inside an app. Then throttle per entity, so a rule that keeps matching does not train analysts to ignore it.

```ini [savedsearches.conf]
alert.suppress = 1
alert.suppress.period = 1h
alert.suppress.fields = dest,user
```

Splunk raises one alert per `dest` and `user` pair, then stays quiet about that pair for an hour. Leaving `alert.suppress.fields` empty throttles the whole search, so the first host to match silences every other compromised host for the full period.

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
- [Splunk Add-on for Microsoft Windows](https://splunkbase.splunk.com/app/742)
- [Splunk: security_content (ESCU)](https://github.com/splunk/security_content)
- [Splunk ESCU: wineventlog_security macro](https://github.com/splunk/security_content/blob/develop/macros/wineventlog_security.yml)
- [Splunk: Throttle alerts](https://docs.splunk.com/Documentation/Splunk/latest/Alert/ThrottleAlerts)
- [Splunk: Time modifiers (_index_earliest)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers)
- [Splunk: tstats](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Tstats)
- [Splunk contentctl: ESCU default TTP schedule](https://github.com/splunk/contentctl/blob/main/contentctl/templates/deployments/escu_default_configuration_ttp.yml)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [Microsoft: Volt Typhoon targets US critical infrastructure](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [Splunk: Volt Typhoon analytic story](https://github.com/splunk/security_content/blob/develop/stories/volt_typhoon.yml)
- [LOLBAS: Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)
- [SigmaHQ: Suspicious Download Via Certutil.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml)
- [SigmaHQ: Successful Overpass the Hash Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_overpass_the_hash.yml)
- [Sophos X-Ops: RDP queries for investigation](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation)
- [Event 4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
