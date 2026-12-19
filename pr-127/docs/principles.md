# Three circles of coverage

> Picture detection coverage as the overlap of attacker techniques, the logs you collect and the rules you run, and see how each failure shrinks it without an error.

Source: https://detection.studio/docs/principles

A technique is covered only where three sets overlap. Attackers use it, a log source you collect records it, and a rule you run matches that log. Rules for techniques attackers skip cost triage time, unread logs cost licence money, and attacker techniques outside the other two circles go unseen.

> [!TIP] Do this
> 1. Count coverage as the centre only, and only where a test event proves it.
> 2. Give each circle's edge its own check, because none of them reports its own shrinkage.

## The model

Turn on each failure below and watch the centre shrink while the error counts stay at zero.

<ThreeCirclesExplorer />

| Region | Example | Cost |
| --- | --- | --- |
| Logged, no rule | Sysmon event 10 arrives, but nothing alerts on LSASS access | A blind spot you pay to store |
| Rule, no log | A rule for auditd `execve` on hosts that don't ship auditd | A rule that runs on schedule and cannot fire |
| No attacker | A rule for a technique absent from the incident reports you track | Tuning work that catches nothing |
| Real coverage | A tested rule on a received source, for a technique seen in intrusions | The part you can report |

## The ten principles

Each one grows a circle or keeps the centre from shrinking without an error. A renamed field, a source arriving later than the rule's look-back and an exclusion grown too wide all leave every system green, so each gets its own check.

| # | Principle | Page |
| --- | --- | --- |
| 1 | Pick techniques from real intrusions | [Real attacker behaviour](https://detection.studio/docs/principles/attackers) |
| 2 | Collect the logs those techniques leave | [Collect on purpose](https://detection.studio/docs/principles/collection) |
| 3 | Check field names after every parser or agent update | [Check fields and sources](https://detection.studio/docs/principles/source-health) |
| 4 | Match what the attacker has to do, not the tool | [Write against behaviour](https://detection.studio/docs/principles/behaviour) |
| 5 | Give every rule an event that must fire and one that must not | [Test and measure rules](https://detection.studio/docs/principles/testing) |
| 6 | Alert when a source goes quiet or falls behind | [Check fields and sources](https://detection.studio/docs/principles/source-health#lag-against-the-look-back) |
| 7 | Report proven coverage every week | [Test and measure rules](https://detection.studio/docs/principles/testing) |
| 8 | Give every exclusion a reason, an owner and a review date | [Filter files](https://detection.studio/docs/pipelines/filters) |
| 9 | Block a technique where a control exists, and keep the rule | [Prevent where you can](https://detection.studio/docs/principles/prevention) |
| 10 | Name one owner per rule | [Operating model](https://detection.studio/docs/operating-model) |

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [Sigma processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
