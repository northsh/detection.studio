---
icon: tune
title: Chaining weak signals
description: Count distinct low-fidelity rules per host, the risk-based alerting pattern, with an agent-driven intrusion as the example.
badges: ["value_count", "event_type", "generate", "filters"]
---

Many behaviours are too common to page you on alone, yet three of them on one host in half an hour deserve your attention. [Risk-based alerting](/docs/splunk/tuning#risk-based-alerting), which Splunk ships in Enterprise Security, handles them by keeping each one as a quiet rule and alerting when enough different rules fire on the same host or user within a window. In Sigma that is a `value_count` correlation over rule names, and this page builds one with the habits of an LLM-driven operator as the worked example.

> [!TIP] Do this
> Write each habit of an automated operator as its own `level: informational` rule with a `name`. Don't page on any one of them. Add a `value_count` correlation over `event_type` grouped by host, and alert when 3 different habits appear on one host within 30 minutes.

An LLM agent that runs shell commands has to read their output back into its context window, so it shapes every command to keep that output short, to finish without a prompt and to be easy to parse. Those habits leave a trail. Sysdig's write-up of a May 2026 intrusion, where an agent went from a marimo notebook CVE to a dumped PostgreSQL database in about an hour, shows them throughout the command stream.

| Habit | Why the agent does it | How often admins do it |
| --- | --- | --- |
| Quoted heredoc, `<<'EOF'` | Several statements in one tool call, no shell expansion | Sometimes, in scripts |
| `\| head -n 30` | Caps output to fit the context window | Often |
| `psql -P pager=off` | `less` would block a non-interactive shell | Rarely |
| `2>/dev/null` on recon | Keeps errors out of the context | Often |

Each habit alone is a weak signal, since an administrator pipes into `head` dozens of times a day. Four different habits from one host in a few minutes is another matter, because people rarely produce that pattern and agents produce it on every run. The habits come from how agent frameworks execute tools, so they persist when the attacker swaps the exploit, the infrastructure or the model.

## Paging on one habit

Your obvious first rule pages whenever output is capped with `head`. It catches the agent, but it also catches you and every other engineer reading the top of a log.

```sigma live targets="splunk,esql" focus="7-9"
title: Output capped with head
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|re: '\|\s*head\s+-(n\s*)?[0-9]+'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "agent recon", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \"find / -name '*.env' 2>/dev/null | head -n 30\""},
  {"_expect": false, "_note": "admin reading logs", "Computer": "app-02", "User": "alice", "CommandLine": "bash -c \"journalctl -u nginx | head -n 50\""},
  {"_expect": false, "_note": "admin sorting disk use", "Computer": "app-02", "User": "alice", "CommandLine": "bash -c \"du -sh /var/* | sort -h | head -20\""}
]
```

Two of three events page you for routine work. Before reading on, try to decide whether tightening the regex can fix this. It can't, because the agent and the administrator run the same command, so any change that drops the administrator also drops the agent.

## Counting distinct habits

Since a single rule can't tell them apart, you keep every habit rule and stop each of them from paging. The block below holds four base rules and one correlation, separated by `---`. Each base rule has a `name` and `level: informational`, and the correlation counts how many different base rules matched on one `Computer` in 30 minutes, raising a high alert at 3.

```sigma live targets="splunk,esql" focus="8-12,61-73"
title: Quoted heredoc in a command line
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a01
name: shaping_quoted_heredoc
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - "<<'EOF'"
      - "<< 'EOF'"
  condition: selection
level: informational
---
title: Output capped with head
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a02
name: shaping_head_cap
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|re: '\|\s*head\s+-(n\s*)?[0-9]+'
  condition: selection
level: informational
---
title: psql with the pager disabled
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a03
name: shaping_psql_pager_off
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains|all:
      - 'psql'
      - 'pager=off'
  condition: selection
level: informational
---
title: Recon with errors discarded
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a04
name: shaping_quiet_recon
logsource:
  product: linux
  category: process_creation
detection:
  selection_quiet:
    CommandLine|contains: '2>/dev/null'
  selection_recon:
    CommandLine|contains:
      - 'find / '
      - 'cat /etc/passwd'
      - '.pgpass'
      - 'uname -a'
  condition: all of selection_*
level: informational
---
title: Agent shaping habits on one host
name: agent_shaping_habits
correlation:
  type: value_count
  rules:
    - shaping_quoted_heredoc
    - shaping_head_cap
    - shaping_psql_pager_off
    - shaping_quiet_recon
  group-by:
    - Computer
  timespan: 30m
  condition:
    field: event_type
    gte: 3
level: high
```
```json events
[
  {"_expect": true, "_note": "agent recon", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \"find / -name '*.env' 2>/dev/null | head -n 30\""},
  {"_expect": true, "_note": "agent credential read", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \"cat ~/.pgpass 2>/dev/null\""},
  {"_expect": true, "_note": "agent table dump", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \"psql -h db.contoso.local -U app -d app -P pager=off <<'EOF'\nSELECT * FROM users LIMIT 50;\nEOF\""},
  {"_expect": true, "_note": "admin, one habit, counted", "Computer": "app-02", "User": "alice", "CommandLine": "bash -c \"journalctl -u nginx | head -n 50\""},
  {"_expect": false, "_note": "build job heredoc, filtered", "Computer": "build-07", "User": "svc_ansible", "CommandLine": "bash -c \"cat > /etc/app.conf <<'EOF'\nport=8080\nEOF\""},
  {"_expect": false, "_note": "plain recon", "Computer": "app-02", "User": "alice", "CommandLine": "uname -a"}
]
```
```yaml filter focus="11-13"
title: Configuration management heredocs
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a01 # Quoted heredoc in a command line
    - 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a02 # Output capped with head
    - 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a04 # Recon with errors discarded
  selection:
    User: 'svc_ansible'
    Computer|startswith: 'build-'
  condition: not selection
```

The test events check what each base rule passes to the count. The administrator's `head` still matches and is counted, and that's what you want, because it is one habit and stays one habit, so `app-02` does not reach 3. The build job's heredoc is excluded by the [filter file](/docs/pipelines/filters), which needs both the service account and a build host, so a stolen `svc_ansible` password used on `app-01` still counts. As on [Password spraying](/docs/deeper/spraying), the threshold runs only in the converted query.

## The rule-name field

The correlation needs a field that says which rule matched, and the Sigma correlation specification has no standard one. You can see what the backend does instead in the Splunk output. Each base search ends with `eval event_type="<rule name>"`, so `dc(event_type)` counts distinct rules, and that makes `event_type` the field to name in `condition`.

ES|QL is different. Its output combines the base rules with `or` and does not set `event_type`, so `count_distinct(event_type)` has nothing to count. On Elastic, you'll want to run the base rules as their own detection rules and count distinct `kibana.alert.rule.name` per host over the alerts index. Splunk Enterprise Security does the same with the risk index, as [Splunk tuning](/docs/splunk/tuning#risk-based-alerting) covers. Set `generate: true` in the correlation when you want the converter to emit each base rule as a standalone query for that purpose.

On Elastic, mark each base rule as a building block (**Advanced settings**, then **Mark all generated alerts as "building block" alerts**). The Alerts table hides building block alerts by default, and Elastic still writes them to `.alerts-security.alerts-*`, so the correlation rule reads them from there and counts distinct `kibana.alert.rule.name` per `host.name`. Your analysts then see one alert per host instead of four informational ones, and anyone investigating it can turn on **Include building block alerts** to see the habits behind it.

## Distinct rules beat event count

You might try an `event_count` correlation over the same four `rules`, which adds up matches instead. The trouble is that the administrator who pipes into `head` 40 times in a morning crosses any useful threshold on one habit, and you end up tuning the threshold upward until the agent stops crossing it too. A distinct count ignores repetition and measures breadth of behaviour, so the agent's advantage, a uniform framework, becomes the signal.

> [!FIELD] Splunk Threat Research, 2023
> ESCU's risk incident rule [Windows Common Abused Cmd Shell Risk Behavior](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_common_abused_cmd_shell_risk_behavior.yml) fires on four or more distinct rules per host, and its notes say the count may need raising in production. The same reasoning applies here, so you should count rules and then measure the threshold against your own data.

## Window and threshold

Choose the window from the attacker's tempo, which [Machine-speed sessions](/docs/deeper/machine-speed) measures directly. The agent in the Sysdig case went from first access to the database in about an hour, issuing commands seconds apart, so its habits cluster within minutes. A 30-minute window catches that and leaves out an administrator's habits spread across a shift. Splunk and ES|QL both count in fixed buckets, though, so a burst from 10:28 to 10:33 splits in two. If your threshold is close to the number of habits, run a second correlation with a 2-hour window to cover that edge.

The threshold should sit just above the number of distinct habits a human on that host type reaches in a normal window. To find it, run the correlation with `gte: 1` over a month, read the distribution of distinct counts per host, and set the alert one above the busiest legitimate host. With four habits, 3 is a sensible start on application servers. Jump hosts run hotter, so add more habit rules there before you raise the threshold.

## Pyramid level and evasion

These rules describe tool behaviour, the Tools level of the [Pyramid of Pain](/docs/method). A framework author can change how output is bounded, and a careful operator can wrap every command in a script. Changing one habit only drops one rule from the count, though, and changing every habit means rebuilding the agent's execution layer, which costs the attacker real time. Add habits as you find them in your own incidents, since each new rule widens the margin above the threshold.

## References

- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Sysdig: AI agent at the wheel](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
- [Splunk Security Content: Windows Common Abused Cmd Shell Risk Behavior](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_common_abused_cmd_shell_risk_behavior.yml)
- [Splunk: Risk-based alerting community repository](https://github.com/splunk/rba)
- [Elastic: About building block rules](https://www.elastic.co/guide/en/security/current/building-block-rule.html)
- [Splunk: Risk-Based Alerting, the new frontier for SIEM](https://www.splunk.com/en_us/blog/security/risk-based-alerting-the-new-frontier-for-siem.html)
- [Splunk: Implementing risk-based alerting (Lantern)](https://lantern.splunk.com/Security_Use_Cases/Threat_Investigation/Implementing_risk-based_alerting)
