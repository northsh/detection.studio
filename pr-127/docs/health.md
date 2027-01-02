# Detection health

> Prove in production that sources arrive, rules run and alerts reach a person, with canary rules, markers traced through the pipeline and a weekly rerun.

Source: https://detection.studio/docs/health

A week without alerts could mean the rule has stopped matching. The tests you ran in CI tell you how the rule behaved when you merged it. To find out whether it still works in production, schedule regular checks and put the rule's [owner](https://detection.studio/docs/detection-as-code#ownership-and-review) in charge of following up.

For each failure below, look for evidence outside the rule's own output. That gives you a way to spot a problem even when the rule itself reports nothing.

| Failure | Check | Page |
| --- | --- | --- |
| A source's volume drops, or a source or host stops sending | Events per source and host against a baseline | [Source and field validation](https://detection.studio/docs/data-quality/validation#a-baseline-per-source), [Silent hosts](https://detection.studio/docs/deeper/silent-hosts) |
| A field the rules read goes empty | Population rate per field per source | [Source and field validation](https://detection.studio/docs/data-quality/validation#a-baseline-per-source) |
| A parser or schema change renames or retypes a field | The field list diffed against last week's | [Schema drift](https://detection.studio/docs/data-quality/validation#schema-drift) |
| A rule errors, times out or is skipped | Failed and skipped runs per rule | [Rule executed](https://detection.studio/docs/detection-as-code/deployment#rule-executed) |
| Events arrive later than the rule's look-back | Lag per source against each rule's window | [Time and missing events](https://detection.studio/docs/time#lag-against-the-look-back) |
| A rule's alert count changes sharply | Alerts per rule per week against its own median | [Alert volume per rule](#alert-volume-per-rule) |
| An exclusion stays after its reason has gone | `expires` and `review` dates on every filter | [Filtering false positives](https://detection.studio/docs/filtering#silence-a-rule-until-a-date) |
| Collection, ingestion, the rule or the alert channel breaks | A canary that runs end to end | [Canary rule](#a-canary-on-a-managed-platform), [marker](#a-marker-through-a-self-built-pipeline) |
| A parser change breaks a rule's true positive | The attack replayed on a canary host every week | [Atomics on canary hosts](https://detection.studio/docs/detection-as-code/deployment#atomics-on-canary-hosts) |
| An upstream release breaks CI with no commit | The CI workflow on a schedule | [Weekly rerun](#rerunning-every-week) |

## A canary on a managed platform

CrowdStrike, Defender and SentinelOne don't expose their pipelines. To measure the delay from outside, deploy the following rule as a detection and time how long it takes to receive the canary alert.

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

The time from the canary's 09:00 run to its alert is the delay an attacker's command would see. It covers collection, ingestion and the rule schedule. Create the task once, as an administrator, on a test host.

```bat
schtasks /create /tn "dstudio-canary" /sc daily /st 09:00 /ru SYSTEM /tr "cmd.exe /c echo dstudio-canary-daily"
```

A canary alert missing by 10:00 means the sensor, the vendor's ingestion or the rule is down.

## A marker through a self-built pipeline

A marker sent through your own pipeline shows which stage broke. In a [data lake](https://detection.studio/docs/datalake), [Loki](https://detection.studio/docs/loki), [SQLite](https://detection.studio/docs/sqlite) or CSV exports, a forwarder stops, an upgrade moves a field, local time loses its zone or a webhook token expires, and nothing raises an error. Write the marker at the source on a schedule, with `logger` on Linux, let the normal pipeline carry it, and check that a canary rule fires on it and that the alert reaches the channel an analyst reads.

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

When the alert is missing, look for the marker in raw storage, the parsed table, the rule output and the channel, in that order. The first stage without it is the one that broke. Run one canary per source family, since a healthy syslog feed says nothing about the CloudTrail export. Store event time and ingest time in separate columns from day one.

## Alert volume per rule

A rule that fired about 20 times a week and then stops needs an explanation before anyone calls the week quiet. A field renamed upstream or a widened filter drops the count to zero, and a parser that starts filling a field with a default value can multiply it. Count alerts per rule per week, compare each week with the rule's own median over the last two months, and send rules that fell to zero or rose fourfold to the owner. Rules with no alerts last week produce no row in a grouped count, so join the counts against the list of deployed rules from [Rule enabled](https://detection.studio/docs/detection-as-code/deployment#rule-enabled).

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

The SIEM side comes from the [canary atomics](https://detection.studio/docs/detection-as-code/deployment#atomics-on-canary-hosts) and [source and field validation](https://detection.studio/docs/data-quality/validation) checks, joined on technique tag into one row per technique per week.

Send every miss to the rule's owner, and count the technique as lost in [coverage](https://detection.studio/docs/coverage/effectiveness) until it passes again.

## References

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [GitHub Docs: Events that trigger workflows (schedule)](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md)
- [Microsoft Learn: Handle ingestion delay in scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
