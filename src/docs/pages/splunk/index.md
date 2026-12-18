---
title: Splunk
description: Splunk forgives sloppy queries and punishes them in cost. Scope every search, and know which clock it runs on.
---

## Pipelines decide the query

The same rule, four ways. Switch tabs.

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

> [!WARNING] No pipeline, no index
> The plain conversion has no `index=` or `sourcetype=`. Splunk then searches your role's default indexes, which is slow and often the wrong data. Prefix your index, or add it in a pipeline.

## Opinions

- **Field names are case-sensitive. Values are not.** `CommandLine="*urlcache*"` matches `URLCACHE`. `commandline=...` matches nothing.
- **Leading wildcards are expensive.** `Image="*\\certutil.exe"` can't use the index lexicon. It still works; it just scans. Data models and `tstats` avoid the scan.
- **Schedule on index time.** A search over `earliest=-15m` silently misses anything that arrives late. [See why](/docs/splunk/late-events).
- **Use `savedsearches` output for deployment.** It writes a `savedsearches.conf` stanza you can ship in an app.

## In this track

<Cards>
<Card title="Windows in Splunk" href="/docs/splunk/windows">Sources, sourcetypes and EventCode vs EventID.</Card>
<Card title="Late events" href="/docs/splunk/late-events">Why _time windows miss events, and the fix.</Card>
</Cards>

## References

- [Splunk: Write better searches](https://docs.splunk.com/Documentation/Splunk/latest/Search/Writebettersearches)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [pySigma Splunk backend](https://github.com/SigmaHQ/pySigma-backend-splunk)
- [Splunk Add-on for Sysmon](https://splunkbase.splunk.com/app/5709)
