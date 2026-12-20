---
icon: target
title: Measuring coverage
description: Measure coverage as the overlap of attacker techniques, collected logs and working rules, and count a technique as proven only when its alert reaches the SIEM.
---

A technique is covered only where attackers use it, a log you collect records it, and a rule you run matches that log. Each of the three can shrink without raising an error.

<CoverageExplorer />

An ATT&CK heat map built from rule tags shows the first step of eight. The table below separates the eight. The sections after it count rules against the log sources your hosts send and the techniques in your threat reports, and then report only the techniques whose alerts reached the SIEM in the same week, as Proven.

## Three circles

Turn on a failure below and the centre shrinks with no error raised.

<ThreeCirclesExplorer />

| Region | Example | Check |
| --- | --- | --- |
| Logged, no rule | Sysmon event 10 arrives, and no rule reads LSASS access | [Rules against ATT&CK](#rules-against-attck) |
| Rule, no log | A rule for auditd `execve` on hosts that don't ship auditd | [Rule log sources received](#rule-log-sources-received) |
| No attacker | A rule for a technique absent from the intrusions you track | [Rules against ATT&CK](#rules-against-attck) |
| Real coverage | A rule on a received source, for a technique seen in intrusions, with a test event that fires | [Testing detections](/docs/testing) |

## From rule to alert

Each step below can fail while every step before it passes. A technique counts as Proven only when the last one passes.

| Step | Failure that leaves the earlier steps green | Check |
| --- | --- | --- |
| Rule exists | Not applicable | `rules/` in the repository |
| Rule enabled | The saved search or analytics rule is disabled in the SIEM | Compare deployed rules with the build, [Testing and deployment](/docs/detection-as-code/deployment) |
| Mapped to ATT&CK | A revoked technique tag drops out of the layer | [`sigma check`](/docs/detection-as-code/deployment#attck-tags) |
| Telemetry available | Hosts don't ship the log the rule reads | [Rule log sources received](#rule-log-sources-received), [Data quality](/docs/data-quality) |
| Tests pass | The rule misses the recorded attack | [Testing detections](/docs/testing) |
| Target query validated | The backend's query matches nothing in the real engine | [Run it in the SIEM](/docs/detection-as-code/deployment#run-it-in-the-siem) |
| Runs in production | A parser change renames the field, or the search errors on schedule | [Detection health](/docs/health) |
| Alert delivered | The alert doesn't reach the queue an analyst reads | [Canary atomics](/docs/testing#atomics-on-canary-hosts) |

A fixture that passes and a source that arrives cover four of the eight steps. Only the canary atomic exercises the enabled rule, its production run and alert delivery together.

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

The 23 `process_access` rules need Sysmon event 10. On hosts without it they deploy, run on schedule and cannot fire. Run the count on the rule folder, then run this hand-written Splunk search over the last seven days, where a category that has rules and a count of zero hosts is the "rule, no log" region.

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

The same check runs on any platform. Count hosts per table, data stream or stream selector over the last seven days. [Log collection](/docs/log-collection) maps techniques to the sources that record them.

## Rules against ATT&CK

`sigma analyze attack` writes an ATT&CK Navigator layer from the `attack.t*` tags on a rule folder. Export a second layer from Navigator with the groups in your threat reports and compare the two.

```bash
sigma analyze attack count rules-layer.json rules/
jq -r '.techniques[].techniqueID' rules-layer.json | sort -u > rules.txt
jq -r '.techniques[].techniqueID' threat-layer.json | sort -u > threat.txt

comm -13 rules.txt threat.txt   # attacker techniques with no rule
comm -23 rules.txt threat.txt   # rules for techniques no tracked group uses
```

A technique in the first `comm` list goes to [Log collection](/docs/log-collection) if no log records it. It gets a rule if one does. Rules in the second list cost triage time.

## Counting rules with sigma analyze

```bash
sigma analyze attack count layer.json rules/
sigma analyze attack count --min-status test --min-level high layer_high.json rules/
```

sigma-cli 4.2.0 writes an [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layer from the `attack.t*` tags. Its filters change the answer on the same 281 rules.

| Rules counted | Techniques with a rule |
| --- | --- |
| Every tagged rule | 150 |
| `test` status or better, `high` level or above | 79 |
| Rules on a log source the estate ingests ([`reach.py`](/docs/log-collection)) | 118 |

The layer knows nothing about logs or tests. Every cell in it is Hoped at best. Rules tagged with a revoked technique drop out of the layer without a warning, which [`sigma check`](/docs/detection-as-code/deployment) catches. In a SigmaHQ clone, `rules-threat-hunting/` and `rules-placeholder/` add more than 140 tagged rules that don't alert, so count `rules/` only.

## Proven, hoped and missing

<Flow title="Checks behind one Proven technique" :steps="[
  { label: 'Recorded attack', sub: 'tp- events or EVTX', icon: 'test' },
  { label: 'sigma match', sub: 'rule fires, noise quiet', icon: 'ci', via: 'pull request' },
  { label: 'Canary atomic', sub: 'alert reaches the SIEM', icon: 'target', via: 'nightly' },
  { label: 'Source health', sub: 'log arrived this week', icon: 'clock', via: 'weekly' },
  { label: 'Proven', sub: 'one row per technique', icon: 'shield', via: 'join on tag', accent: true },
]" />

A technique counts as Proven when these checks pass in the same week. A parser update can fail the canary after the first two passed in CI.

| State | Meaning |
| --- | --- |
| Proven | The rule's true positive fires, its false positive stays quiet, its source arrived this week, and its canary alert reached the SIEM |
| Hoped | A rule exists, but it has no test, its source isn't confirmed, or its canary raised no alert |
| Missing | No rule, or no source for the rule to read |

| Technique | Tests | Source | Canary | State |
| --- | --- | --- | --- | --- |
| T1098 Account Manipulation | Pass | Backstage audit arriving | Alert fired | Proven |
| T1003.001 LSASS Memory | Pass | Sysmon arriving | No alert in 30 minutes | Hoped |
| T1053.003 Cron | Pass | auditd not shipped | Not run | Missing |

The LSASS rule passes its tests and Sysmon arrives from its hosts, and it still counts as Hoped because the canary atomic raised no alert in 30 minutes and Proven needs that alert in the SIEM. The cron rule passes its tests and still counts as Missing, because the auditd log isn't shipped to the SIEM.

| Week | Proven | Hoped | Missing |
| --- | --- | --- | --- |
| 2026-W49 | 41 | 77 | 588 |
| 2026-W50 | 44 | 76 | 586 |
| 2026-W51 | 39 | 81 | 586 |

In week 51 five techniques moved from Proven to Hoped, the pattern a stopped source or a renamed field leaves.

## Reporting to leadership

The weekly report carries the Proven count per tactic with its trend, the Missing list with an owner per gap, and these figures. An ATT&CK coverage percentage counts tags, so it stays out.

| Figure | Source |
| --- | --- |
| Log coverage | Expected hosts and sources reporting, from [Data quality](/docs/data-quality) |
| Efficacy | Scheduled atomics whose expected rule fired |
| False positive rate | Alerts closed as false positive, per rule over 90 days |
| Mean time to respond | Alert created to first analyst action |
| Mean time to resolve | Alert created to alert closed |

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ATT&CK Navigator source](https://github.com/mitre-attack/attack-navigator)
- [Sigma tags appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
