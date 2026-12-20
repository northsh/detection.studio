---
icon: target
title: Three circles of coverage
description: Picture detection coverage as the overlap of attacker techniques, the logs you collect and the rules you run, and see how each failure shrinks it without an error.
badges: ["coverage", "ATT&CK", "source health"]
---

A technique is covered only where attackers use it, a collected log records it and a rule matches that log. Turn on a failure below and the centre shrinks with no error raised.

<ThreeCirclesExplorer />

| Region | Example | Check |
| --- | --- | --- |
| Logged, no rule | Sysmon event 10 arrives, and no rule reads LSASS access | [Rules against ATT&CK](#rules-against-attck) |
| Rule, no log | A rule for auditd `execve` on hosts that don't ship auditd | [Rule log sources received](#rule-log-sources-received) |
| No attacker | A rule for a technique absent from the intrusions you track | [Rules against ATT&CK](#rules-against-attck) |
| Real coverage | A rule on a received source, for a technique seen in intrusions, with a test event that fires | [Test and measure rules](/docs/principles/testing) |

## Rule log sources received

`sigma analyze logsource` counts rules per log source. Output for a folder of Windows rules:

```text
Logsource                 | Overall | Critical | High | Medium | Low | Informational | None
--------------------------+---------+----------+------+--------+-----+---------------+-----
file_event                | 167     | 7        | 90   | 61     | 9   | 0             | 0
process_creation          | 146     | 2        | 67   | 68     | 8   | 1             | 0
process_access            | 23      | 0        | 18   | 4      | 1   | 0             | 0
dns_query                 | 23      | 1        | 5    | 13     | 4   | 0             | 0
```

The 23 `process_access` rules need Sysmon event 10. On hosts without it they deploy, run on schedule and cannot fire. Run the count on the rule folder, then this hand-written Splunk search, where a category with rules and a count of zero is the "rule, no log" region.

```bash
sigma analyze logsource - rules/windows/
```

```spl [Splunk]
index=* earliest=-7d
  ((source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode IN (1, 7, 10, 11, 22))
  OR (source="XmlWinEventLog:Security" EventCode=4688)
  OR (source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104))
| stats dc(host) AS hosts count BY source EventCode
```

## Rules against ATT&CK

`sigma analyze attack` writes an ATT&CK Navigator layer from the `attack.t*` tags on a rule folder. Export a second layer from Navigator with the groups in your threat reports and compare the two.

```bash
sigma analyze attack count rules-layer.json rules/
jq -r '.techniques[].techniqueID' rules-layer.json | sort -u > rules.txt
jq -r '.techniques[].techniqueID' threat-layer.json | sort -u > threat.txt

comm -13 rules.txt threat.txt   # attacker techniques with no rule
comm -23 rules.txt threat.txt   # rules for techniques no tracked group uses
```

A technique in the first `comm` list goes to [Collect on purpose](/docs/principles/collection) if no log records it. It gets a rule if one does. Rules in the second list cost triage time.

## Principles and their pages

| # | Principle | Page |
| --- | --- | --- |
| 1 | Pick techniques from real intrusions | [Real attacker behaviour](/docs/principles/attackers) |
| 2 | Collect the logs those techniques leave | [Collect on purpose](/docs/principles/collection) |
| 3 | Check field names after every parser or agent update | [Check fields and sources](/docs/principles/source-health) |
| 4 | Match what the attacker has to do, not the tool | [Write against behaviour](/docs/principles/behaviour) |
| 5 | Give every rule an event that must fire and one that must not | [Test and measure rules](/docs/principles/testing) |
| 6 | Alert when a source goes quiet or falls behind | [Check fields and sources](/docs/principles/source-health#lag-against-the-look-back) |
| 7 | Report proven coverage every week | [Test and measure rules](/docs/principles/testing) |
| 8 | Give every exclusion a reason, an owner and a review date | [Filter files](/docs/pipelines/filters) |
| 9 | Block a technique where a control exists, and keep the rule | [Prevent where you can](/docs/principles/prevention) |
| 10 | Name one owner per rule | [Operating model](/docs/operating-model) |

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
