---
icon: stream
title: Watch your sources
description: Baseline the volume and delay of every log source, and alert when a source drops, falls behind or loses a field.
---

Every rule assumes its log arrives on time with the fields it matches on. Record each source's normal events per hour and its normal delay, and treat a drop in volume, a jump in lag or a field that turns empty as an alert in its own right. None of those failures raises an error, so the rules that read the source go quiet and look well tuned.

> [!TIP] Do this
> 1. Write down events per hour and 95th percentile lag for every source, from a normal week.
> 2. Alert when volume falls below half the baseline for that hour, when lag passes the shortest look-back of any rule on the source, or when a field your rules match on comes back empty.
> 3. Pick every rule's window by arrival time, or size its look-back to the worst lag you measured.
> 4. On a managed platform, plant a harmless canary event each day and time how long it takes to appear.

## A baseline per source

One row per source is enough to start. This is Contoso's sheet, filled in from a quiet week in November.

| Source | Events per hour | Lag, p95 | Field to check | Rules reading it |
| --- | --- | --- | --- | --- |
| Sysmon, servers | 180,000 to 260,000 | 2 min | `CommandLine`, `ParentImage` | 140 |
| Windows Security, DCs | 40,000 to 90,000 | 4 min | `TargetUserName`, `IpAddress` | 35 |
| CloudTrail, all accounts | 6,000 to 20,000 | 12 min | `userIdentity.arn` | 60 |
| Okta System Log | 2,000 to 9,000 | 3 min | `actor.alternateId` | 18 |

The last column tells you what a broken source costs. A CloudTrail delay that grows past 15 minutes blinds 60 rules at once, which ranks it above any single rule bug.

## Lag against the look-back

A rule that runs every 15 minutes over the last 15 minutes of event time misses every CloudTrail event that arrives 20 minutes late. The search for its window ran before the event existed, and no later run looks that far back. You fix it by choosing the window by arrival time, or by widening the look-back to the worst lag plus the schedule. [Late events](/docs/late-events) has the arrival-time field and setting for each SIEM, and the queries that measure lag per source.

Lag changes with the estate. A collector upgrade, a new region or a backlog after an outage can double it overnight, so measure it daily and compare it to the shortest look-back on the source.

## A canary on a managed platform

CrowdStrike, Defender and SentinelOne don't show you their pipeline. You can still time it from outside. Run a harmless command with a marker on a test host, note the time, and search for the marker until it appears.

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

Deploy the rule as a detection. The time from the command to the alert covers collection, ingestion and the rule schedule, which is the delay an attacker's command would see too. Run the canary daily, chart the delay, and alert when the canary is missing or late.

## The check your team runs

Each morning, compare yesterday against the baseline and open a ticket for every source that breaks a threshold. The [operating model](/docs/operating-model#log-health-before-rules) puts these measures on one dashboard with a playbook for each failure. For hosts that stopped sending altogether, run the per-SIEM queries on [Silent hosts](/docs/deeper/silent-hosts#hosts-that-stopped-sending), which also tell an offline host from a filtered one.

A managed platform team owns the canary and the empty-field check, since the vendor owns the pipe. A self-built pipeline owns every row of the baseline, from collector to parser to index, and should alert on each stage separately.

## References

- [Elastic: Troubleshoot ingestion pipeline delay](https://github.com/elastic/docs-content/blob/main/troubleshoot/security/detection-rules.md)
- [Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021)](https://techcommunity.microsoft.com/t5/azure-sentinel/handling-ingestion-delay-in-azure-sentinel-scheduled-alert-rules/ba-p/2052851)
- [Sigma specification: process_creation log source](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
