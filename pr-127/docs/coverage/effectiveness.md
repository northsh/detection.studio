# Measuring effectiveness

> Record a detection's evidence state from Applicable to Monitored, and report a technique as covered only when its alert reached the SIEM this week.

Source: https://detection.studio/docs/coverage/effectiveness

Your dashboard says you cover 150 techniques. If that figure comes from counting `attack.t*` tags in your rule repository, it tells you what the rules were written to catch.

Pick one technique. Did the logs arrive from the production host? Check whether the rule matched the attack and whether an analyst received the alert.

## Evidence states

Look for the last state you can support with evidence. A check can fail even when all the earlier ones passed. Count the technique as covered once it reaches Verified, and keep counting it only while Monitored continues to pass.

| State | Evidence | Failure that leaves the earlier states green | Check |
| --- | --- | --- | --- |
| Applicable | The technique is in a segment's scope after the not-applicable review | Not applicable | [Scoping ATT&CK](https://detection.studio/docs/coverage/scoping#scoping-the-matrix-by-estate) |
| Observable | A log that records the technique arrived from that segment this week, with the fields the rule reads | Hosts don't ship the log the rule reads | [Rule log sources received](https://detection.studio/docs/coverage#rule-log-sources-received), [Source and field validation](https://detection.studio/docs/data-quality/validation) |
| Implemented | A rule in `rules/` reads that log and carries a current technique tag | A revoked technique tag drops out of the layer | [`sigma check`](https://detection.studio/docs/detection-as-code/testing) |
| Tested | A recorded true positive fires and a recorded false positive stays quiet | The rule misses the recorded attack | [Testing detections](https://detection.studio/docs/testing) |
| Validated | The converted query returns the same events in the real SIEM engine | The backend's query matches nothing in the real engine | [Run it in the SIEM](https://detection.studio/docs/detection-as-code/deployment#run-it-in-the-siem) |
| Deployed | The rule is enabled in the SIEM at the version the build produced | The saved search or analytics rule is disabled | [Deployment validation](https://detection.studio/docs/detection-as-code/deployment) |
| Verified | A canary atomic on a production host raised an alert in the queue an analyst reads | The alert doesn't reach the queue | [Canary atomics](https://detection.studio/docs/detection-as-code/deployment#atomics-on-canary-hosts) |
| Monitored | Source volume, rule execution and alert volume pass their scheduled checks | A parser change renames the field, or the search errors on schedule | [Detection health](https://detection.studio/docs/health) |

A green CI run gets you to Validated. A passing fixture and a source that arrives take you to Tested. To reach Verified, run a canary atomic on a production host so you can check the enabled rule, its scheduled run and delivery of the resulting alert to the analyst's queue in a single test.

## Evidence names what was tested

A coverage claim needs a record of what was tested. "LSASS dumping is covered" can't be checked by anyone. The record below can, and a reader sees that only the ProcDump variant ran.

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

A rule change sends the record back to Implemented until the tests run again, because the deployed build then differs from the recorded commit. Each line names a rule version, a fixture or host, a SIEM, a date and a result. The `not_tested` line is the part leadership most needs, because it states where coverage remains uncertain.

## Proven, hoped and missing

<Flow title="Checks behind one Proven technique" :steps="[
  { label: 'Recorded attack', kind: 'file', sub: 'tp- events or EVTX' },
  { label: 'sigma match', kind: 'process', sub: 'rule fires, noise quiet', via: 'pull request', icon: 'rule' },
  { label: 'Canary atomic', kind: 'action', sub: 'alert reaches the SIEM', via: 'nightly' },
  { label: 'Source health', kind: 'query', sub: 'log arrived this week', via: 'weekly' },
  { label: 'Proven', kind: 'state', sub: 'one row per technique', via: 'join on tag', accent: true },
]" />

Proven, Hoped and Missing compress the eight states for a weekly report. Proven means Verified and Monitored in the same week. Hoped covers Implemented to Deployed, and Missing is an applicable technique with no rule, or with a rule whose log doesn't arrive. A technique counts as Proven when these checks pass in the same week. A parser update can fail the canary after the first two passed in CI.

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

The LSASS rule counts as Hoped because its canary atomic raised no alert in 30 minutes, and Proven needs that alert in the SIEM. Its tests pass and Sysmon arrives from its hosts. The cron rule passes its tests and still counts as Missing, because the auditd log isn't shipped to the SIEM.

| Week | Proven | Hoped | Missing |
| --- | --- | --- | --- |
| 2026-W49 | 41 | 77 | 588 |
| 2026-W50 | 44 | 76 | 586 |
| 2026-W51 | 39 | 81 | 586 |

A stopped source or a renamed field shows up as techniques moving from Proven to Hoped, as five did in week 51.

## Reporting to leadership

The weekly report carries the Proven count per tactic with its trend, the Missing list with an owner per gap, and these figures. An ATT&CK coverage percentage counts tags, so it stays out.

| Figure | Source |
| --- | --- |
| Log coverage | Expected hosts and sources reporting, from [Source and field validation](https://detection.studio/docs/data-quality/validation) |
| Efficacy | Scheduled atomics whose expected rule fired |
| False positive rate | Alerts closed as false positive over all closed alerts, per rule over 90 days, with the benign true positive share beside it |
| Mean time to respond | Alert created to first analyst action |
| Mean time to resolve | Alert created to alert closed |

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
