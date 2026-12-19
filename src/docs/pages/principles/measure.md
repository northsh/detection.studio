---
icon: target
title: Measure proven coverage
description: Track the ATT&CK techniques you can prove you catch, rerun the proof every week and report the trend.
badges: ["ATT&CK", "sigma analyze", "reporting"]
---

Principle 7 is to measure what you can prove. A technique counts as caught when a test event makes its rule fire, a benign event leaves it quiet, and the log source the rule reads is arriving. Rerun those three checks every week and report the trend, since a rule that passed in March can go silent in May after a parser update.

> [!TIP] Do this
> 1. Give every technique one of three states, Proven, Hoped or Missing.
> 2. Rerun the tests and the source checks weekly, and keep each week's states.
> 3. Report the change in Proven per tactic, with the Missing list attached.
> 4. Leave the ATT&CK coverage percentage out of every report.

## Proven, hoped and missing

| State | Meaning |
| --- | --- |
| Proven | A rule exists, its [test events](/docs/first-rule#prove-it-with-events) fire and its benign events stay quiet, and the source arrived this week |
| Hoped | A rule exists, but it has no test, or its source hasn't been confirmed |
| Missing | No rule, or no source for the rule to read |

Here is one week for four Contoso techniques, using the log sources from [Collect on purpose](/docs/principles/collection).

| Technique | Rule | Test fires | Benign quiet | Source arriving | State |
| --- | --- | --- | --- | --- | --- |
| T1098 Account Manipulation | Backstage admin token | Yes | Yes | Backstage audit | Proven |
| T1003.001 LSASS Memory | Sysmon event 10 access mask | No test yet | No test yet | Sysmon | Hoped |
| T1053.003 Cron | auditd crontab edit | Yes | Yes | auditd not shipped | Missing |
| T1621 MFA Request Generation | None | No rule | No rule | Backstage, if it logs MFA prompts | Missing |

The cron rule passes its tests and still counts as Missing, because nothing in the SIEM can trigger it. Hoped is the state to work down first, since each row needs a test or a source check, where a Missing row needs a new rule or a new log.

## Rerunning every week

The weekly run has two halves. [CI](/docs/ci) replays every rule's test events and records which fire, and a [source health](/docs/principles/source-health) check confirms each source in `sources.yml` sent events in the last seven days. Join the two on technique tag and write one row per technique per week, so the trend comes from a file you can audit.

| Week | Proven | Hoped | Missing |
| --- | --- | --- | --- |
| 2026-W49 | 41 | 77 | 588 |
| 2026-W50 | 44 | 76 | 586 |
| 2026-W51 | 39 | 81 | 586 |

The drop in week 51 is the alert. Five techniques moved from Proven to Hoped in one week, which usually means a source stopped or a field was renamed, and the weekly row tells you which.

## Counting rules with sigma analyze

sigma-cli 4.2.0 can count the rule side. `sigma analyze attack` writes an [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layer from the `attack.t*` tags, scored by rule count, highest level or summed levels. Its filters change the answer a lot on the same 281 rules.

```bash
sigma analyze attack count layer.json rules/
sigma analyze attack count --min-status test --min-level high layer_high.json rules/
```

| Rules counted | Techniques with a rule |
| --- | --- |
| Every tagged rule | 150 |
| `test` status or better, `high` level or above | 79 |
| Rules on a log source the estate ingests (`reach.py`) | 118 |

The layer knows nothing about your logs or tests, so every row of it is Hoped at best. A rule tagged with a revoked technique drops out of a fresh layer without a warning, which [`sigma check`](/docs/ci) in CI catches. If you count from a SigmaHQ clone, point the command at `rules/` only, because `rules-threat-hunting/` and `rules-placeholder/` hold more than 140 tagged rules that aren't meant to alert.

## Reading the numbers

In the slice above, 67 of the 118 techniques with a rule rest on a single rule, and many of those match a tool name or a command line, which score low on the [robustness scale](/docs/principles/behaviour#scoring-rules). Five rules on one technique aren't five times the coverage either, because they usually read the same field from the same log and fail together when that log stops.

## Reporting to leadership

Send leadership the Proven count per tactic and its weekly trend, with the Missing list and a named owner for each gap. Don't send an ATT&CK coverage percentage. It counts tags, and an auditor who sees one will treat 100% as the target. The other figures worth reporting, such as false positive rate and time to respond, are in [Numbers to report](/docs/operating-model#numbers-to-report).

## References

- [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Sigma tags appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md)
- [ATT&CK T1053.003: Cron](https://attack.mitre.org/techniques/T1053/003/)
