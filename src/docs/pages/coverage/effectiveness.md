---
icon: shield
title: Measuring effectiveness
description: Record a detection's evidence state from Applicable to Monitored, and report a technique as covered only when its alert reached the SIEM this week.
---

If your coverage dashboard reports that you've covered 150 ATT&CK techniques, it's worth taking a moment to understand how that figure was calculated.

Counting `attack.t*` tags in your Sigma repository tells you which techniques you've written detections for. To find out whether those detections would work today, you'll also need to establish whether the relevant logs are arriving, whether the deployed queries match the activity and whether the resulting alerts reach an analyst's queue.

Keeping track of those stages separately makes it easier to find where a detection has stopped working, even when the rule itself hasn't changed. Consider a rule for dumping LSASS memory. The same tag stays on the dashboard whether or not the machines you're trying to protect still send the events the rule needs.

## Evidence states

Read down the table until you reach a check you can't support with evidence for the segment you're assessing. For this measure, start counting a technique as covered once it reaches Verified. To keep counting it, check that it still meets the requirements for Monitored.

| State | Evidence | Failure that leaves the earlier states green | Check |
| --- | --- | --- | --- |
| Applicable | The technique is in a segment's scope after the not-applicable review | Not applicable | [Scoping ATT&CK](/docs/coverage/scoping#scoping-the-matrix-by-estate) |
| Observable | A log that records the technique arrived from that segment this week, with the fields the rule reads | Hosts don't ship the log the rule reads | [Rule log sources received](/docs/coverage#rule-log-sources-received), [Source and field validation](/docs/data-quality/validation) |
| Implemented | A rule in `rules/` reads that log and carries a current technique tag | A revoked technique tag drops out of the layer | [`sigma check`](/docs/detection-as-code/testing) |
| Tested | A recorded true positive fires and a recorded false positive stays quiet | The rule misses the recorded attack | [Testing detections](/docs/testing) |
| Validated | The converted query returns the same events in the real SIEM engine | The backend's query matches nothing in the real engine | [Run it in the SIEM](/docs/detection-as-code/deployment#run-it-in-the-siem) |
| Deployed | The rule is enabled in the SIEM at the version the build produced | The saved search or analytics rule is disabled | [Deployment validation](/docs/detection-as-code/deployment) |
| Verified | A canary atomic on a production host raised an alert in the queue an analyst reads | The alert doesn't reach the queue | [Canary atomics](/docs/detection-as-code/deployment#atomics-on-canary-hosts) |
| Monitored | Source volume, rule execution and alert volume pass their scheduled checks | A parser change renames the field, or the search errors on schedule | [Detection health](/docs/health) |

For the LSASS rule, you can reach Tested by showing that the source arrives and that the rule picks up a recorded attack while ignoring a benign example. A passing CI run takes you to Validated only if it also runs the converted query against those events in the real SIEM engine.

Once you've deployed that version, run a canary atomic on a production host. Following the event through the scheduled search to the analyst's queue lets you verify delivery as well as the match.

## Evidence names what was tested

Someone reading a report that says “LSASS dumping is covered” might reasonably assume you've tried several ways of dumping memory. Look at the record below and follow the ProcDump test from its fixture to the incident in the queue. How far does that evidence extend?

```yaml [evidence/T1003.001.yml]
technique: T1003.001
rule: 5afee48e-67dd-4e03-a783-f74259dcf998   # SigmaHQ: Potential LSASS Process Dump Via Procdump
commit: 3f2c1a7                               # the build the evidence applies to
tested:
  - fixture: tests/tp-procdump-lsass.json
    result: fired
  - fixture: tests/fp-defender-scan.json
    result: quiet
validated: Sentinel, 2026-12-17, query returned the procdump event
verified: Atomic Red Team T1003.001 ProcDump test on WS-CANARY-01, incident in the SOC queue after 6 minutes
not_tested: comsvcs.dll MiniDump, direct syscalls, a renamed procdump binary
```

The incident on the canary host gives you evidence for ProcDump on that build. The `not_tested` line tells anyone relying on the result which other variants remain uncertain. Keep the rule version with the fixture or host, SIEM, date and result so you can trace each claim back to a run.

When you change the rule, the previous result still describes the recorded commit. Put the new version back at Implemented until you run the tests again.

## Proven, hoped and missing

For a weekly report, follow one technique through the diagram. Notice how the test result, the canary run and the source check come from different places and have to agree for the same week.

<Flow title="Checks behind one Proven technique" :steps="[
  { label: 'Recorded attack', kind: 'file', sub: 'tp- events or EVTX' },
  { label: 'sigma match', kind: 'process', sub: 'rule fires, noise quiet', via: 'pull request', icon: 'rule' },
  { label: 'Canary atomic', kind: 'action', sub: 'alert reaches the SIEM', via: 'nightly' },
  { label: 'Source health', kind: 'query', sub: 'log arrived this week', via: 'weekly' },
  { label: 'Proven', kind: 'state', sub: 'one row per technique', via: 'join on tag', accent: true },
]" />

The weekly report groups the eight states under three names. Proven requires Verified and Monitored in the same week. Passing the tests in CI is only part of that evidence, since a parser update could still prevent the canary alert from reaching the queue.

For a rule with incomplete evidence, distinguish an unanswered question from a confirmed gap. If you haven't checked whether the source is arriving, record Hoped. If you've established that the source is unavailable, was left out of collection or has stopped arriving, record Missing. An applicable technique without a rule also belongs under Missing.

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

Compare the LSASS and cron rows. Both rules passed their tests. Sysmon events are arriving, but the LSASS canary produced no alert in 30 minutes, so the technique stays at Hoped while you investigate. In the cron example the hosts aren't sending auditd events. That puts it in Missing even though there's a working rule.

Keeping these categories separate also helps you interpret a change from one week to the next.

| Week | Proven | Hoped | Missing |
| --- | --- | --- | --- |
| 2026-W49 | 41 | 77 | 588 |
| 2026-W50 | 44 | 76 | 586 |
| 2026-W51 | 39 | 81 | 586 |

In week 51 the Proven count fell by five and Hoped rose by five. The totals alone can't tell you which techniques changed or why. Compare the individual records before attributing the change to a renamed field or a stopped source. If you confirm that the feed stopped, move the affected technique to Missing.

## Reporting to leadership

Give leadership the weekly Proven count for each tactic and show how it has changed. For each Missing technique, name the person responsible for closing the gap. The measures below help explain the work still to do, which a percentage based on ATT&CK tags would leave out.

| Figure | Source |
| --- | --- |
| Log coverage | Expected hosts and sources reporting, from [Source and field validation](/docs/data-quality/validation) |
| Efficacy | Scheduled atomics whose expected rule fired |
| False positive rate | Alerts closed as false positive over all closed alerts, per rule over 90 days, with the benign true positive share beside it |
| Mean time to respond | Alert created to first analyst action |
| Mean time to resolve | Alert created to alert closed |

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
