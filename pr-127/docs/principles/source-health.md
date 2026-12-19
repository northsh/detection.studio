# Check fields and sources

> Confirm each log source arrives on time with the fields your rules name, and alert when one drops, lags or loses a field.

Source: https://detection.studio/docs/principles/source-health

A rule that names a field your index doesn't hold, or reads a source that stopped arriving, still converts and runs. It matches nothing and raises no error, so a broken source looks like a quiet network. Check fields at conversion, and alert on each source's volume, lag and empty fields before you tune any rule.

> [!TIP] Do this
> 1. Convert with a [pipeline](https://detection.studio/docs/pipelines) for your SIEM that ends in the [unknown-field guard](https://detection.studio/docs/pipelines#failing-on-unknown-fields) and the [allow-list](https://detection.studio/docs/pipelines#allow-listing-fields), and let [CI](https://detection.studio/docs/ci) fail the pull request.
> 2. Record events per hour, p95 lag and the empty share of each rule field for every source, from a normal week.
> 3. Alert when volume falls below half the baseline for that hour, when lag passes the shortest look-back on the source, or when a rule field's empty share jumps.
> 4. On a managed platform, plant a canary event each day and time its arrival.

## One rule, three schemas

The rule uses the field names Sysmon writes. Read how each target spells them.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="8-10"
title: certutil downloads a file
id: 6b0d5c1e-2f4a-4c8e-9a71-0d3e5b8c2f10
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: 'urlcache'
    User: 'CONTOSO\svc-deploy'
  condition: selection
level: medium
```

Splunk with no pipeline keeps `Image`, `CommandLine` and `User`, which is right only if your Sysmon add-on keeps Sysmon's names. The `ecs_windows` pipeline writes `process.executable`, `process.command_line` and `user.name`. `microsoft_xdr` writes `FolderPath` and `ProcessCommandLine` and splits the user into `AccountName` and `AccountDomain`.

The ES|QL query compares `user.name` with `contoso\svc-deploy`. ECS keeps the domain in `user.domain`, so on an agent that follows ECS this clause matches no event and the rule stays silent. Upload a sample of your own events in the [Studio](https://detection.studio/), which lists the rule fields your data doesn't have, before you trust any rule on `User`.

## Confirming each source arrives

Every rule's `logsource` claims a source exists. In Splunk, this hand-written search lists each index and sourcetype with its latest event over the search window.

```spl
| tstats count latest(_time) AS last_seen WHERE index=* BY index, sourcetype
| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M")
```

Then list the fields your rules need after the pipeline, and diff that list against the fields the SIEM has parsed.

```sh
sigma analyze fields -t splunk -p <pipeline> rules/
```

A source with no rows takes its techniques out of your [coverage count](https://detection.studio/docs/principles/collection). For single hosts that stopped sending, run the per-SIEM queries on [silent hosts](https://detection.studio/docs/deeper/silent-hosts#hosts-that-stopped-sending), which also tell an offline host from a filtered one.

## A baseline per source

One row per source, from a quiet week. The last column ranks the work.

| Source | Events per hour | Lag, p95 | Fields to check | Rules reading it |
| --- | --- | --- | --- | --- |
| Sysmon, servers | 180,000 to 260,000 | 2 min | `CommandLine`, `ParentImage` | 140 |
| Windows Security, DCs | 40,000 to 90,000 | 4 min | `TargetUserName`, `IpAddress` | 35 |
| CloudTrail, all accounts | 6,000 to 20,000 | 12 min | `userIdentity.arn` | 60 |
| Okta System Log | 2,000 to 9,000 | 3 min | `actor.alternateId` | 18 |

A CloudTrail delay past 15 minutes blinds 60 rules at once, which outranks any single rule bug.

For the fields column, count per hour the share of events where each field is missing or empty, in the SIEM's own language, since platforms store missing and empty differently. Compare it with the same hours a week earlier. A share that jumps after an agent, parser or connector rollout is a schema change, so open a ticket against the source before you touch a rule. A self-built pipeline can run this check in the parser's CI. On a managed platform, run it when the vendor's release notes mention a table your rules read.

## Lag against the look-back

Each day, compare every source's p95 lag with the shortest look-back of any rule that reads it, and open a ticket when the lag passes it. A collector upgrade, a new region or a backlog after an outage can double lag overnight. [Late events](https://detection.studio/docs/late-events) explains how late arrivals fall outside a rule's window, with the arrival-time setting for each SIEM and the queries that measure lag.

## A canary on a managed platform

CrowdStrike, Defender and SentinelOne don't show you their pipeline, so time it from outside. Run a harmless command with a marker on a test host and deploy this rule as a detection.

```bat
cmd.exe /c echo dstudio-canary-20261219-0900
```

```sigma live targets="kusto@microsoft_xdr,log_scale@crowdstrike_falcon,splunk" focus="7-9"
title: Detection canary command
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\cmd.exe'
    CommandLine|contains: 'dstudio-canary-'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "The 09:00 canary on the test host", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c echo dstudio-canary-20261219-0900", "Computer": "CANARY-WIN01.contoso.com"},
  {"_expect": false, "_note": "An ordinary echo from a build script", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c echo build finished", "Computer": "BUILD07.contoso.com"}
]
```

The time from command to alert covers collection, ingestion and the rule schedule, the same delay an attacker's command would see. Run it daily, chart the delay, and alert when the canary is missing or late.

## References

- [pySigma: processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Sigma specification: process_creation log source](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
- [Elastic: Troubleshoot ingestion pipeline delay](https://github.com/elastic/docs-content/blob/main/troubleshoot/security/detection-rules.md)
- [Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021)](https://techcommunity.microsoft.com/t5/azure-sentinel/handling-ingestion-delay-in-azure-sentinel-scheduled-alert-rules/ba-p/2052851)
