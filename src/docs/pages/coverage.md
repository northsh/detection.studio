---
icon: target
title: Coverage
description: Treat coverage as the overlap of attacker techniques, collected logs and working rules, and find the rules whose log source doesn't arrive.
---

Your ATT&CK heat map shows a rule for credential access. Is your laptop covered? To work that out, you'll need to know which events the laptop records when someone tries to get at credentials and whether those events reach the rule in a form it can recognise.

Follow the intrusion below and watch what happens to each step. Even when you collect the right event, a gap in your rules or an exclusion can keep it out of the results.

<CoverageExplorer />

To find the same gaps in your own environment, start with the techniques that apply to the systems you run. The articles below explain how to work out which logs you need and how to check that an alert reaches an analyst.

| Article | Question it answers |
| --- | --- |
| [Scoping ATT&CK](/docs/coverage/scoping) | Which techniques apply to the systems you run, and which of them your rules and logs reach |
| [Telemetry requirements](/docs/coverage/telemetry) | Which log each detection needs, and how to collect it with the fields intact |
| [Measuring effectiveness](/docs/coverage/effectiveness) | What evidence shows a rule works, from a passing test to an alert an analyst reads |

## Three circles

The centre of the diagram shows where you have a working rule and the right logs for a technique attackers use. Switch on a failure. The overlap can shrink without the SIEM reporting an error.

<ThreeCirclesExplorer />

| Region | Example | Check |
| --- | --- | --- |
| Logged, no rule | Sysmon event 10 arrives, and no rule reads LSASS access | [Rules against ATT&CK](/docs/coverage/scoping#rules-against-attck) |
| Rule, no log | A rule for auditd `execve` on hosts that don't ship auditd | [Rule log sources received](#rule-log-sources-received) |
| No attacker | A rule for a technique absent from the intrusions you track | [Rules against ATT&CK](/docs/coverage/scoping#rules-against-attck) |
| Real coverage | A rule on a received source, for a technique seen in intrusions, with a test event that fires | [Measuring effectiveness](/docs/coverage/effectiveness) |

## Rule log sources received

Imagine you stop receiving one of your Windows logs. To see which rules that affects, run `sigma analyze logsource` on your rule folder. Look at the row for process access in this example.

```text
Logsource                 | Overall | Critical | High | Medium | Low | Informational | None
--------------------------+---------+----------+------+--------+-----+---------------+-----
file_event                | 167     | 7        | 90   | 61     | 9   | 0             | 0
process_creation          | 146     | 2        | 67   | 68     | 8   | 1             | 0
process_access            | 23      | 0        | 18   | 4      | 1   | 0             | 0
dns_query                 | 23      | 1        | 5    | 13     | 4   | 0             | 0
```

For those 23 `process_access` rules to work on hosts where you rely on Sysmon, you need to receive event 10. The searches can still run on schedule if that event stops arriving.

Use the hand-written Splunk search below to see how many hosts sent each event your rules need over the last seven days. Look for missing rows. If none of the hosts sent event 10, the results won't include a row for it at all.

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

Even if you see the row, check whether the count includes as many hosts as you expected. On other platforms, count hosts per table, data stream or stream selector over the same seven days.

Use [Scoping ATT&CK](/docs/coverage/scoping#choosing-sources-by-technique) to identify which sources to check for a given technique. Once you know which ones arrive, [Source and field validation](/docs/data-quality/validation) explains how to alert if a source stops sending events.

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
