# Coverage

> Treat coverage as the overlap of attacker techniques, collected logs and working rules, and find the rules whose log source doesn't arrive.

Source: https://detection.studio/docs/coverage

A tag puts a technique on your ATT&CK heat map. To find out how much protection that tag represents, pick a technique attackers use in your environment and check whether the logs you collect record it in a form that one of your deployed rules can match.

<CoverageExplorer />

You can check where coverage falls short by comparing the three circles below, then counting how many hosts send the logs your rules need. The linked articles explore each part in more detail.

| Article | Question it answers |
| --- | --- |
| [Scoping ATT&CK](https://detection.studio/docs/coverage/scoping) | Which techniques apply to the systems you run, and which of them your rules and logs reach |
| [Telemetry requirements](https://detection.studio/docs/coverage/telemetry) | Which log each detection needs, and how to collect it with the fields intact |
| [Measuring effectiveness](https://detection.studio/docs/coverage/effectiveness) | What evidence shows a rule works, from a passing test to an alert an analyst reads |

## Three circles

Turn on a failure and watch the centre of the diagram shrink. You can lose that coverage without seeing an error.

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

On hosts that don't send Sysmon event 10, all 23 `process_access` rules can run on schedule without ever firing. Compare the count from your rule folder with the results of this hand-written Splunk search over the last seven days. Check for missing categories. If your rules need a category that none of your hosts reported, it may be absent from the results. The diagram labels this region "rule, no log".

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
