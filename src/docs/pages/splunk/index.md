---
icon: splunk
title: Splunk
description: Splunk runs loosely scoped queries without complaint, but they are slow and expensive. Scope every search to the right data and choose which timestamp it filters on.
---

Splunk accepts almost any search you give it, and that is both its convenience and its trap. A query with no index, a leading wildcard or the wrong field name still runs and still returns something, so a converted Sigma rule can look healthy while it reads the wrong data or scans far more events than it needs to. Detection engineers who move rules into Splunk from another SIEM meet this first, because the rule logic carries over cleanly while the scoping does not. This page shows how a pipeline decides what the converted search looks like, which habits keep scheduled searches fast and complete, and how Splunk's own detection content is structured.

## How the pipeline changes the query

The same Sigma rule can become several different Splunk searches, depending on how your Windows data was collected and which field names your add-ons produce. The pipeline is the part of the conversion that knows those details. Use the target menu on the example below to compare the same rule with four different pipelines.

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

Each pipeline fits a different collection setup, and choosing the wrong one produces a search that runs without error but never matches. The table lists what each pipeline adds and when it is the right choice.

| Pipeline | Adds | Use when |
|---|---|---|
| none | nothing | You alias fields yourself in `props.conf`. |
| `sysmon` | `EventID=1` | Sysmon via the [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709). |
| `windows-audit` | `EventID=4688`, `Image` becomes `NewProcessName` | Security 4688 only. No `OriginalFileName` exists there, so that branch never matches. |
| `splunk_cim` | `Processes.*` data model fields | You search accelerated [CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) data with `tstats`. |

> [!WARNING] The plain conversion has no index
> The plain conversion has no `index=` or `sourcetype=` term. Splunk then searches the default indexes for your role, which is slow and often the wrong data. Add the index to the front of the search yourself, or add it in a pipeline so every converted rule gets it.

## Habits that keep Splunk searches fast and correct

Most problems with converted rules in Splunk come from a few behaviours of the search language that differ from other SIEMs. Each one is easy to handle once you know about it, and each one fails silently if you do not.

Field names are case-sensitive, but values are not. A search for `CommandLine="*urlcache*"` matches an event whose command line contains `URLCACHE`, while the same search written as `commandline=...` matches nothing at all, because no field has that exact name. When a rule returns nothing, a mismatch in field name case is one of the first things to check.

Leading wildcards are expensive. A term such as `Image="*\\certutil.exe"` cannot use the index lexicon, so Splunk has to scan every event in the time range to evaluate it. Sigma's `endswith` modifier produces exactly this kind of term, which makes it common in converted rules. Searching data models with `tstats`, as the `splunk_cim` pipeline does, avoids that scan.

Scheduled searches should filter on index time. A search over `earliest=-15m` misses any event that arrives late, and nothing reports the miss, so the rule appears to work while it has gaps. [Late events](/docs/splunk/late-events) explains why this happens and how to change the search window.

For deployment, use the `savedsearches` output format. It writes a `savedsearches.conf` stanza that you can ship inside an app, so the schedule and alert settings travel with the query instead of being set by hand.

## In this track

<Cards>
<Card title="Windows in Splunk" icon="windows" href="/docs/splunk/windows">Which sources and field names the Windows add-on produces, and how pipelines have to match them.</Card>
<Card title="Late events" icon="clock" href="/docs/splunk/late-events">Why searches on _time miss events that arrive late, and how to search by index time instead.</Card>
</Cards>

## The pattern Splunk's own detections follow

Splunk publishes its own detection rules as the [Enterprise Security Content Update](https://github.com/splunk/security_content) (ESCU). These rules are written by people who run them across many customer environments, so their structure reflects problems that show up at scale. Every ESCU detection follows the same pattern, and it is worth copying in your own rules.

```spl [ESCU pattern]
| tstats `security_content_summariesonly` count min(_time) as firstTime
    from datamodel=Endpoint.Processes
    where Processes.process_name="certutil.exe" Processes.process="*urlcache*"
    by Processes.dest Processes.user Processes.process
| `drop_dm_object_name(Processes)`
| `certutil_download_filter`
```

Each detection ends in its own filter macro, here `certutil_download_filter`. Allow-lists and other local tuning go inside that macro rather than in the search itself, so a content update can replace the detection without overwriting your exclusions.

The summaries-only macro at the start trades completeness for speed. It makes `tstats` read only data that acceleration has already summarised, which is fast but leaves out the most recent events. ESCU searches therefore end their time window a few minutes in the past, so the summaries have caught up before the search runs.

Source macros cover both Windows formats. The `sysmon` macro matches both `WinEventLog` and `XmlWinEventLog` sources, because collection settings differ between forwarders and a single environment can contain both. A rule that names only one of them misses events from the hosts that use the other.

## Throttling alerts per host

A scheduled search that keeps matching the same activity raises a new alert on every run, and analysts quickly learn to ignore a rule that repeats itself. Throttling solves this by suppressing repeat alerts that share the same values for a set time. Set it per entity rather than for the whole search, so one noisy host does not hide alerts about the others.

```ini [savedsearches.conf]
alert.suppress = 1
alert.suppress.period = 1h
alert.suppress.fields = dest,user
```

With these settings, Splunk raises one alert for each combination of `dest` and `user` and then stays quiet about that combination for an hour. A different host or user in the same period still produces its own alert.

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
- [Splunk: security_content (ESCU)](https://github.com/splunk/security_content)
- [Splunk: Throttle alerts](https://docs.splunk.com/Documentation/Splunk/latest/Alert/ThrottleAlerts)
- [Splunk: contentctl](https://github.com/splunk/contentctl)
