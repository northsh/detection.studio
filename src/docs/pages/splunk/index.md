---
icon: splunk
title: Splunk
description: Splunk runs loosely scoped queries without complaint, but they are slow and expensive. Scope every search and choose which timestamp it filters on.
---

## Pipelines decide the query

Use the target menu to compare the same rule with four different pipelines.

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
> The plain conversion has no `index=` or `sourcetype=`. Splunk then searches your role's default indexes, which is slow and often the wrong data. Prefix your index, or add it in a pipeline.

## Opinions

- **Field names are case-sensitive, but values are not.** `CommandLine="*urlcache*"` matches `URLCACHE`, while `commandline=...` matches nothing.
- **Leading wildcards are expensive.** `Image="*\\certutil.exe"` can't use the index lexicon, so Splunk scans every event in range. Data models and `tstats` avoid that scan.
- **Schedule on index time.** A search over `earliest=-15m` misses any event that arrives late, and nothing reports the miss. [Late events](/docs/splunk/late-events) explains why.
- **Use `savedsearches` output for deployment.** It writes a `savedsearches.conf` stanza you can ship in an app.

## In this track

<Cards>
<Card title="Windows in Splunk" icon="windows" href="/docs/splunk/windows">Which sources and field names the Windows add-on produces.</Card>
<Card title="Late events" icon="clock" href="/docs/splunk/late-events">Why searches on _time miss late events, and how to fix them.</Card>
</Cards>

## How Splunk's own content does it

Splunk's [Enterprise Security Content Update](https://github.com/splunk/security_content) rules follow one pattern, and it is worth copying.

```spl [ESCU pattern]
| tstats `security_content_summariesonly` count min(_time) as firstTime
    from datamodel=Endpoint.Processes
    where Processes.process_name="certutil.exe" Processes.process="*urlcache*"
    by Processes.dest Processes.user Processes.process
| `drop_dm_object_name(Processes)`
| `certutil_download_filter`
```

- **Each detection ends in its own filter macro.** Allow-lists go in `certutil_download_filter`, so a content update never overwrites your tuning.
- **The summaries-only macro trades completeness for speed.** It reads only data that acceleration has already summarised. ESCU searches therefore end their window a few minutes in the past.
- **Source macros cover both Windows formats.** The `sysmon` macro matches both `WinEventLog` and `XmlWinEventLog` sources, because collection settings differ between forwarders.

## Alert once per host, not once per run

Throttling suppresses repeat alerts for the same values for a set time. Set it per entity, so one noisy host does not hide alerts from the others.

```ini [savedsearches.conf]
alert.suppress = 1
alert.suppress.period = 1h
alert.suppress.fields = dest,user
```

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
- [Splunk: security_content (ESCU)](https://github.com/splunk/security_content)
- [Splunk: Throttle alerts](https://docs.splunk.com/Documentation/Splunk/latest/Alert/ThrottleAlerts)
- [Splunk: contentctl](https://github.com/splunk/contentctl)
