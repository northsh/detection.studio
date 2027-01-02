---
icon: shield
title: Detection health
description: Prove in production that sources arrive, rules run and alerts reach a person, with canary rules, markers traced through the pipeline and a weekly rerun.
---

It's been a quiet week. A rule that usually fires every morning hasn't produced a single alert, and you have no way of knowing from the alert count alone whether the activity has stopped or the rule has. The tests you ran in CI tell you how the rule behaved when you merged it. To find out whether it still works in production, schedule regular checks and put the rule's [owner](/docs/detection-as-code#ownership-and-review) in charge of following up.

For each failure below, look for evidence outside the rule's own output. That gives you a way to spot a problem even when the rule itself reports nothing.

| Failure | Check | Page |
| --- | --- | --- |
| A source's volume drops, or a source or host stops sending | Events per source and host against a baseline | [Source and field validation](/docs/data-quality/validation#a-baseline-per-source), [Silent hosts](/docs/deeper/silent-hosts) |
| A field the rules read goes empty | Population rate per field per source | [Source and field validation](/docs/data-quality/validation#a-baseline-per-source) |
| A parser or schema change renames or retypes a field | The field list diffed against last week's | [Schema drift](/docs/data-quality/validation#schema-drift) |
| A rule errors, times out or is skipped | Failed and skipped runs per rule | [Rule executed](/docs/detection-as-code/deployment#rule-executed) |
| Events arrive later than the rule's look-back | Lag per source against each rule's window | [Time and missing events](/docs/time#lag-against-the-look-back) |
| A rule's alert count changes sharply | Alerts per rule per week against its own median | [Alert volume per rule](#alert-volume-per-rule) |
| An exclusion stays after its reason has gone | `expires` and `review` dates on every filter | [Filtering false positives](/docs/filtering#silence-a-rule-until-a-date) |
| Collection, ingestion, the rule or the alert channel breaks | A canary that runs end to end | [Canary rule](#a-canary-on-a-managed-platform), [marker](#a-marker-through-a-self-built-pipeline) |
| A parser change breaks a rule's true positive | The attack replayed on a canary host every week | [Atomics on canary hosts](/docs/detection-as-code/deployment#atomics-on-canary-hosts) |
| An upstream release breaks CI with no commit | The CI workflow on a schedule | [Weekly rerun](#rerunning-every-week) |

## A canary on a managed platform

On managed platforms such as CrowdStrike, Defender and SentinelOne, you can measure how long it takes an alert to reach you even if you can't see what happens to the event inside the vendor's service. Give the service something predictable to detect. The canary rule below looks for a distinctive string in a command you can schedule on a test host.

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

Create the task once on a test host using an administrator account. Each morning, measure the time between the canary's 09:00 run and the alert. That interval includes collection, ingestion and the wait for the next scheduled search. It gives you an estimate of the delay you'd see for a similar command on that host.

```bat
schtasks /create /tn "dstudio-canary" /sc daily /st 09:00 /ru SYSTEM /tr "cmd.exe /c echo dstudio-canary-daily"
```

If the alert hasn't arrived by 10:00, first confirm that the task ran. You can then investigate the sensor, the vendor's ingestion service and the rule to find out where the delay or failure occurred.

## A marker through a self-built pipeline

With a pipeline you manage yourself, you can often trace the canary through each stage. Whether your rules read from a [data lake](/docs/datalake), [Loki](/docs/loki), [SQLite](/docs/sqlite) or CSV exports, you may get little warning when a forwarder stops or a webhook token expires. Even if the events arrive, an upgrade can move a field or strip the time zone from a local timestamp.

Send a distinctive marker through the same route as the events you're checking. On Linux you could schedule `logger` to write it at the source. Check for a match in the canary rule's output and then look for the alert in the channel an analyst reads.

```bash
logger -t ds-canary "ds-canary $(date -u +%Y%m%dT%H%MZ)"
```

<Flow title="Marker path, checked in this order" :steps="[
  { label: 'logger on the host', kind: 'process', sub: 'ds-canary with a UTC timestamp', group: 'Source host' },
  { label: 'Raw storage', kind: 'store', sub: 'the forwarder delivered it', etl: ['extract', 'load'] },
  { label: 'Parsed table', kind: 'store', sub: 'fields and time zone intact', etl: ['transform'] },
  { label: 'Canary rule output', kind: 'event', sub: 'the rule ran and matched', accent: true },
  { label: 'Alert channel', kind: 'service', sub: 'an analyst can read it', via: 'webhook' },
]" />

If the alert doesn't arrive, look for the marker in raw storage and then in the parsed table. If it's present in both, check the rule output and the delivery channel. The first place you can't find the marker tells you where to start investigating.

Keep event time and ingest time in separate columns from the outset so you can measure delays. Give each source family its own canary, since a healthy syslog feed tells you little about the last CloudTrail export.

## Alert volume per rule

For a rule that usually fires about 20 times a week, a sudden drop to zero might be your first indication that someone has renamed a field upstream or widened a filter. Watch for increases too. A parser that starts filling an empty field with a default value can multiply the alert count.
 Count alerts per rule per week, compare each week with the rule's own median over the last two months, and send rules that fell to zero or rose fourfold to the owner. Rules with no alerts last week produce no row in a grouped count, so join the counts against the list of deployed rules from [Rule enabled](/docs/detection-as-code/deployment#rule-enabled).

## Rerunning every week

CI can start failing with no commit to `rules/`, as when an ATT&CK release revokes a technique a rule is tagged with. This schedule reruns the same workflow, `sigma check` included, on the default branch every Monday at 06:00 UTC.

```diff [.github/workflows/sigma.yml]
 on:
   pull_request:
   push:
     branches: [main]
+  schedule:
+    - cron: "0 6 * * 1"
```

To relate a missing alert to the rules it affects, bring the results of your [canary atomics](/docs/detection-as-code/deployment#atomics-on-canary-hosts) and [source and field validation](/docs/data-quality/validation) checks together by technique tag. Keep one row per technique per week so you can see when the evidence first changed.

Send every miss to the rule's owner, and count the technique as lost in [coverage](/docs/coverage/effectiveness) until it passes again.

## References

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [GitHub Docs: Events that trigger workflows (schedule)](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
