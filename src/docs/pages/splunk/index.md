---
icon: splunk
title: Splunk
description: Scope every search to the right data, and pick the timestamp it filters on.
---

Splunk accepts almost any search you give it, and that is both its convenience and its trap. A query with no index, a leading wildcard or the wrong field name still runs and still returns something. A converted Sigma rule can therefore look healthy while it reads the wrong data or scans far more events than it needs to.

Detection engineers who move rules into Splunk from another SIEM meet this first, because the rule logic carries over cleanly while the scoping does not. This page shows how a [pipeline](/docs/pipelines) shapes the converted search, which habits keep scheduled searches fast and complete, and what Splunk's own detection content teaches.

## What the pipeline changes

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

Each pipeline fits a different collection setup, and the wrong one produces a search that runs without error but never matches.

| Pipeline | Adds | Use when |
|---|---|---|
| none | nothing | You alias fields yourself in `props.conf`. |
| `sysmon` | `EventID=1` | Sysmon via the [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709). |
| `windows-audit` | `EventID=4688`, `Image` becomes `NewProcessName` | Security 4688 only. No `OriginalFileName` exists there, so that branch never matches. |
| `splunk_cim` | `Processes.*` data model fields | You search accelerated [CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) data with `tstats`. |

> [!WARNING] The plain conversion has no index
> The plain conversion has no `index=` or `sourcetype=` term. Splunk then searches the default indexes for your role, which is slow and often the wrong data. Add the index to the front of the search yourself, or add it in a pipeline so every converted rule gets it.

The rule itself is also narrower than it looks. It only knows the `-urlcache` flag, and `certutil` has more than one way to fetch a file.

> [!FIELD] LOLBAS Project, 2018
> The [LOLBAS entry for certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/), first written by Oddvar Moe, lists `-verifyctl` and `-URL` as download flags ([T1105](https://attack.mitre.org/techniques/T1105/)) next to `-urlcache`. Splunk's [Windows File Download Via CertUtil](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_file_download_via_certutil.yml) and SigmaHQ's [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) both match all three, so copy their flag list rather than the single flag you saw in one incident.

## Search habits

Most problems with converted rules in Splunk come from a few behaviours of the search language that differ from other SIEMs. Each one fails silently if you do not know about it.

Field names are case-sensitive, but values are not. A search for `CommandLine="*urlcache*"` matches a command line that contains `URLCACHE`. The same search written as `commandline=...` matches nothing, because no field has that exact name. When a rule returns nothing, check the case of its field names first.

Leading wildcards are expensive. A term such as `Image="*\\certutil.exe"` cannot use the index lexicon, so Splunk scans every event in the time range to evaluate it. Sigma's `endswith` modifier produces exactly this kind of term.

> [!TIP] Let tstats do the scan
> Searching an accelerated data model with `tstats`, as the `splunk_cim` pipeline does, avoids the raw event scan. The [Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) also gives you `process_name`, which turns a leading wildcard into an exact match.

Scheduled searches should filter on index time. A search over `earliest=-15m` misses any event that arrives late, and nothing reports the miss. [Late events](/docs/splunk/late-events) explains why and how to change the window.

For deployment, use the `savedsearches` output format. It writes a `savedsearches.conf` stanza that you can ship inside an app, so the schedule and alert settings travel with the query.

## In this track

<Cards>
<Card title="Windows in Splunk" icon="windows" href="/docs/splunk/windows">Sources and field names from the Windows add-on.</Card>
<Card title="Late events" icon="clock" href="/docs/splunk/late-events">Why _time misses late events, and how index time fixes it.</Card>
</Cards>

## How Splunk's detections are built

Splunk publishes its own detection rules as the [Enterprise Security Content Update](https://github.com/splunk/security_content) (ESCU), written by the Splunk Threat Research Team. These rules run across many customer environments, so their structure reflects problems that show up at scale. Every ESCU detection follows the same pattern, and it is worth copying.

```spl [ESCU pattern]
| tstats `security_content_summariesonly` count min(_time) as firstTime
    from datamodel=Endpoint.Processes
    where Processes.process_name="certutil.exe" Processes.process="*urlcache*"
    by Processes.dest Processes.user Processes.process
| `drop_dm_object_name(Processes)`
| `certutil_download_filter`
```

Each detection ends in its own filter macro, here `certutil_download_filter`. Allow-lists and other local tuning go inside that macro rather than in the search itself. A content update can then replace the detection without overwriting your exclusions.

The summaries-only macro at the start decides between speed and completeness. Set to `true`, it makes `tstats` read only data that acceleration has already summarised, which leaves out the most recent events. ESCU now ships it as `false`, so searches also read raw events that are not summarised yet, and [Hunting and tuning](/docs/splunk/tuning) explains the trade. ESCU's default schedule still ends each window ten minutes in the past, as [Late events](/docs/splunk/late-events) shows.

ESCU groups detections into analytic stories, one per campaign or technique family, and the stories show which data a threat demands.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Microsoft [reported](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) that Volt Typhoon relied almost exclusively on living-off-the-land techniques and hands-on-keyboard activity. Splunk's [Volt Typhoon analytic story](https://github.com/splunk/security_content/blob/develop/stories/volt_typhoon.yml) answers with 46 detections for LOLBin use, command-line activity and LSASS dumps. In December 2026, 25 of them searched the `Endpoint.Processes` data model, so without process creation data more than half of the story cannot run.

Source macros cover every format a forwarder might produce. The [`sysmon` macro](https://github.com/splunk/security_content/blob/develop/macros/sysmon.yml) matches both `WinEventLog` and `XmlWinEventLog` sources, because one environment can contain both. A rule that names only one of them misses the hosts that use the other.

## Throttling per host

A scheduled search that keeps matching the same activity raises a new alert on every run, and analysts quickly learn to ignore a rule that repeats itself. Throttling suppresses repeat alerts that share the same values for a set time. Set it per entity rather than for the whole search, so one noisy host does not hide alerts about the others.

```ini [savedsearches.conf]
alert.suppress = 1
alert.suppress.period = 1h
alert.suppress.fields = dest,user
```

Splunk now raises one alert for each combination of `dest` and `user`, then stays quiet about that combination for an hour. A different host or user in the same period still produces its own alert.

> [!WARNING] Throttle on the entity, not the rule
> Leaving `alert.suppress.fields` empty throttles the whole search. The first host to match then silences every other host for the full period, so a second compromised host in that hour raises no alert.

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
- [Splunk: security_content (ESCU)](https://github.com/splunk/security_content)
- [Splunk: Throttle alerts](https://docs.splunk.com/Documentation/Splunk/latest/Alert/ThrottleAlerts)
- [Splunk: contentctl](https://github.com/splunk/contentctl)
- [Splunk: Windows File Download Via CertUtil](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_file_download_via_certutil.yml)
- [Microsoft: Volt Typhoon targets US critical infrastructure](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [Splunk: Volt Typhoon analytic story](https://github.com/splunk/security_content/blob/develop/stories/volt_typhoon.yml)
- [LOLBAS: Certutil](https://lolbas-project.github.io/lolbas/Binaries/Certutil/)
- [SigmaHQ: Suspicious Download Via Certutil.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml)
