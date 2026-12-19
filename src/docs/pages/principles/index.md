---
icon: target
title: Three circles of coverage
description: Picture detection coverage as the overlap of attacker techniques, the logs you collect and the rules you run, and see how each failure shrinks it without an error.
badges: ["coverage", "ATT&CK", "source health"]
---

A technique is covered only where three sets overlap. Attackers use it, a log source you collect records it, and a rule you run matches that log. Rules for techniques attackers skip cost triage time, unread logs cost licence money, and attacker techniques outside the other two circles go unseen.

> [!TIP] Do this
> 1. Count coverage as the centre only, and only where a test event proves it.
> 2. Watch each circle's edge with its own check, because none of them reports its own shrinkage.

## The model

Turn on each failure below and watch the centre. The status list keeps reporting zero errors.

<ThreeCirclesExplorer />

| Region | Example | Cost |
| --- | --- | --- |
| Logged, no rule | Sysmon event 10 arrives, but nothing alerts on LSASS access | A blind spot you pay to store |
| Rule, no log | A rule for auditd `execve` on hosts that don't ship auditd | A rule that runs on schedule and cannot fire |
| No attacker | A rule for a technique absent from the incident reports you track | Tuning work that catches nothing |
| Real coverage | A tested rule on a received source, for a technique seen in intrusions | The part you can report |

## Failures that raise no error

Each failure in the explorer leaves every system green. A search on a field the parser renamed is still valid, so the SIEM returns zero rows and logs a successful run. Events that arrive 40 minutes late still arrive, so ingest volume looks normal, while a rule that [looks back 15 minutes](/docs/late-events) has already searched an empty window. An exclusion that drops too much is the rule working as written.

Zero results look the same as a quiet network, to an analyst and to an AI agent triaging the queue. So test the edges directly. Replay a known event through every rule on a schedule, and alert when a source's volume drops or its lag grows, as on [silent hosts](/docs/deeper/silent-hosts).

## The ten principles

Each principle grows a circle or protects the centre.

| # | Principle | Circle |
| --- | --- | --- |
| 1 | [Real attacker behaviour](/docs/principles/attackers) | Draws the attacker circle from incidents |
| 2 | [Collect on purpose](/docs/principles/collection) | Grows the log circle |
| 3 | [Check your field names](/docs/principles/fields) | Protects the rule circle from renamed fields |
| 4 | [Write against behaviour](/docs/principles/behaviour) | Grows the rule circle and keeps it when tools change |
| 5 | [Test with real data](/docs/principles/testing) | Proves the centre |
| 6 | [Watch your sources](/docs/principles/source-health) | Protects the log circle from late and silent sources |
| 7 | [Measure proven coverage](/docs/principles/measure) | Tracks the centre's size weekly |
| 8 | [Tune with a paper trail](/docs/principles/tuning) | Protects the rule circle from wide exclusions |
| 9 | [Prevent where you can](/docs/principles/prevention) | Takes techniques out of the attacker circle |
| 10 | [Portable rules and named owners](/docs/principles/ownership) | Keeps rules through platform moves, with a person who notices a shrinking centre |

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [Sigma processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
