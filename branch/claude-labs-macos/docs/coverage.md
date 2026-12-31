# Coverage

> Treat coverage as the overlap of attacker techniques, collected logs and working rules, and find the rules whose log source doesn't arrive.

Source: https://detection.studio/docs/coverage

A technique is covered only where attackers use it, a log you collect records it, and a rule you run matches that log. Each of the three can shrink without raising an error. An ATT&CK heat map built from rule tags measures only the third.

<CoverageExplorer />

The three circles below and the log source count are the cheapest checks on coverage. Three articles take each part further.

| Article | Question it answers |
| --- | --- |
| [Scoping ATT&CK](https://detection.studio/docs/coverage/scoping) | Which techniques apply to the systems you run, and which of them your rules and logs reach |
| [Telemetry requirements](https://detection.studio/docs/coverage/telemetry) | Which log each detection needs, and how to collect it with the fields intact |
| [Measuring effectiveness](https://detection.studio/docs/coverage/effectiveness) | What evidence shows a rule works, from a passing test to an alert an analyst reads |

## Three circles

Turn on a failure below and the centre shrinks with no error raised.

<ThreeCirclesExplorer />

| Region | Example | Check |
| --- | --- | --- |
| Logged, no rule | Sysmon event 10 arrives, and no rule reads LSASS access | [Rules against ATT&CK](https://detection.studio/docs/coverage/scoping#rules-against-attck) |
| Rule, no log | A rule for auditd `execve` on hosts that don't ship auditd | [Rule log sources received](#rule-log-sources-received) |
| No attacker | A rule for a technique absent from the intrusions you track | [Rules against ATT&CK](https://detection.studio/docs/coverage/scoping#rules-against-attck) |
| Real coverage | A rule on a received source, for a technique seen in intrusions, with a test event that fires | [Measuring effectiveness](https://detection.studio/docs/coverage/effectiveness) |

## Rule log sources received

A count of rules per log source shows which rules depend on a log you may not collect. `sigma analyze logsource` prints one, here for a folder of Windows rules:

```text
Logsource                 | Overall | Critical | High | Medium | Low | Informational | None
--------------------------+---------+----------+------+--------+-----+---------------+-----
file_event                | 167     | 7        | 90   | 61     | 9   | 0             | 0
process_creation          | 146     | 2        | 67   | 68     | 8   | 1             | 0
process_access            | 23      | 0        | 18   | 4      | 1   | 0             | 0
dns_query                 | 23      | 1        | 5    | 13     | 4   | 0             | 0
```

On hosts without Sysmon event 10, the 23 `process_access` rules deploy, run on schedule and cannot fire. Run the count on the rule folder, then run this hand-written Splunk search over the last seven days, where a category that has rules and a count of zero hosts is the "rule, no log" region.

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

On any other platform, count hosts per table, data stream or stream selector over the same seven days. [Scoping ATT&CK](https://detection.studio/docs/coverage/scoping#choosing-sources-by-technique) maps techniques to the sources that record them, and [Source and field validation](https://detection.studio/docs/data-quality/validation) alerts when a source that used to arrive stops.

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
