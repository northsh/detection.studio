---
icon: shield
title: Detection health
description: Prove in production that sources arrive, rules run and alerts reach a person, with canary rules, markers traced through the pipeline and a weekly rerun.
---

A rule that stops matching raises no error, and on a dashboard it looks the same as a quiet week. CI proves a rule's logic at merge time. Production needs its own checks, run on a schedule and owned by the rule's [owner](/docs/detection-as-code#ownership-and-review).

| Failure | Check | Page |
| --- | --- | --- |
| A source stops arriving or a field goes empty | Volume and field population per source | [Data quality](/docs/data-quality) |
| Events arrive later than the rule's look-back | Lag per source against each rule's window | [Time and missing events](/docs/time) |
| Collection, ingestion, the rule or the alert channel breaks | A canary that runs end to end | [Canary rule](#a-canary-on-a-managed-platform), [marker](#a-marker-through-a-self-built-pipeline) |
| A parser change breaks a rule's true positive | The attack replayed on a canary host every week | [Testing detections](/docs/testing#atomics-on-canary-hosts) |
| An upstream release breaks CI with no commit | The CI workflow on a schedule | [Weekly rerun](#rerunning-every-week) |

## A canary on a managed platform

CrowdStrike, Defender and SentinelOne don't expose their pipeline. You time the delay from outside. Deploy this rule as a detection.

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
  {"_expect": true, "_note": "The 09:00 scheduled canary on the test host", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c echo dstudio-canary-daily", "Computer": "CANARY-WIN01.contoso.com"},
  {"_expect": false, "_note": "An ordinary echo from a build script", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c echo build finished", "Computer": "BUILD07.contoso.com"}
]
```

Run this once, as an administrator, on a test host. The time from the 09:00 run to the alert covers collection, ingestion and the rule schedule. An attacker's command would see the same delay.

```bat
schtasks /create /tn "dstudio-canary" /sc daily /st 09:00 /ru SYSTEM /tr "cmd.exe /c echo dstudio-canary-daily"
```

A canary alert missing by 10:00 means the sensor, the vendor's ingestion or the rule is down.

## A marker through a self-built pipeline

In a [data lake](/docs/datalake), [Loki](/docs/loki), [SQLite](/docs/sqlite) or CSV exports, your team owns every stage from collector to alert. A forwarder stops, an upgrade moves a field, local time loses its zone or a webhook token expires, and nothing raises an error. Write a marker at the source on a schedule, with `logger` on Linux, let the normal pipeline carry it, and check that a canary rule fires on it and that the alert reaches the channel an analyst reads.

```bash
logger -t ds-canary "ds-canary $(date -u +%Y%m%dT%H%MZ)"
```

When the alert is missing, look for the marker in raw storage, the parsed table, the rule output and the channel, in that order. The first stage without it is the one that broke. Run one canary per source family, since a healthy syslog feed says nothing about the CloudTrail export. Store event time and ingest time in separate columns from day one.

## Rerunning every week

An ATT&CK release can revoke a technique a rule is tagged with, and `sigma check` starts failing with no commit to `rules/`, so this schedule reruns the same workflow on the default branch every Monday at 06:00 UTC.

```diff [.github/workflows/sigma.yml]
 on:
   pull_request:
   push:
     branches: [main]
+  schedule:
+    - cron: "0 6 * * 1"
```

The SIEM side comes from the [canary atomics](/docs/testing#atomics-on-canary-hosts) and [data quality](/docs/data-quality) checks, joined on technique tag into one row per technique per week.

Send every miss to the rule's owner, and count the technique as lost in [coverage](/docs/coverage) until it passes again.

## References

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [GitHub Docs: Events that trigger workflows (schedule)](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
