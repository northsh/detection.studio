# Correlation and sequencing

> Count events, distinct values or rule matches per entity within a time window, chain quiet rules into one alert, and check which backends convert each correlation type.

Source: https://detection.studio/docs/correlation

One failed logon may mean little until you see the same address trying many accounts. A single `| head -n 30` can also be hard to interpret until you see other signs of an intrusion on the same host.

Sigma expresses these patterns as [correlation rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md). A correlation rule refers to base rules by their `name` and groups matches by one or more fields within a `timespan`.

| Type | Fires when | Example on these docs |
| --- | --- | --- |
| `event_count` | Matches per group reach the condition | [Many failures against one account](https://detection.studio/docs/deeper/spraying) |
| `value_count` | Distinct values of a field per group reach the condition | [Accounts per source address](https://detection.studio/docs/deeper/spraying), [habits per host](#chaining-weak-signals) |
| `value_sum`, `value_avg`, `value_percentile` | A number added up or averaged per group reaches the condition | [Bytes downloaded per role](https://detection.studio/docs/thresholds#volume-and-the-group-field) |
| `temporal` | Every listed rule matches within the timespan, in any order | None yet |
| `temporal_ordered` | Every listed rule matches within the timespan, in the listed order | [A spray followed by a success](https://detection.studio/docs/deeper/spraying#spray-followed-by-a-success) |

A correlation can name another correlation in its `rules`, so a spray count can feed an ordered sequence.

## Windows and thresholds

Start with the default settings and watch how the timeline groups an hour of failed logons from three addresses. The `timespan` sets the length of each window. Within it, the rule uses a `value_count` to count distinct accounts per source.

Switch to a sliding window to see how the backend's choice of boundaries affects which bursts trigger an alert. Try a longer window and then a lower threshold, checking which addresses you catch after each change.

<CorrelationExplorer />

## Chaining weak signals

Make each common behaviour a `level: informational` rule with a `name`, and count distinct rule names per host with `value_count`. Counting events or summing scores fails. One rule firing hundreds of times on admin work crosses any threshold.

An LLM agent reads output into its context, so it caps output and discards errors. The example is the agent in Sysdig's write-up of a May 2026 intrusion, from a marimo CVE to a dumped PostgreSQL database in under an hour.

| Habit | Reason | Admins do it |
| --- | --- | --- |
| Quoted heredoc, `<<'EOF'` | Several statements in one tool call | Sometimes |
| `\| head -n 30` | Fits the context window | Often |
| `psql -P pager=off` | `less` would block the shell | Rarely |
| `2>/dev/null` on recon | Keeps errors out of the context | Often |

<Flow title="Four habit rules counted per host" :steps="[
  { label: 'Base rules, level informational', kind: 'file', branches: [
    { label: 'shaping_quoted_heredoc', kind: 'file' },
    { label: 'shaping_head_cap', kind: 'file' },
    { label: 'shaping_psql_pager_off', kind: 'file' },
    { label: 'shaping_quiet_recon', kind: 'file' },
  ] },
  { label: 'value_count of rule names', kind: 'query', sub: 'grouped by Computer, 30 minutes', via: 'matches' },
  { label: 'agent_shaping_habits', kind: 'event', sub: 'level high, 3 or more distinct rules', accent: true },
]" />

```sigma live focus="8-12,61-73"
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
```json replay
[
  {"note": "An agent shows three of the habits in one minute", "alert": true, "every": "30s", "events": [
    {"Computer": "app-01", "User": "www-data", "CommandLine": "find / -name '*.env' 2>/dev/null | head -n 30"},
    {"Computer": "app-01", "User": "www-data", "CommandLine": "cat ~/.pgpass 2>/dev/null"},
    {"Computer": "app-01", "User": "www-data", "CommandLine": "psql -h db.contoso.local -U app -P pager=off -c 'SELECT 1'"}
  ]},
  {"note": "An admin reads logs through head twenty times", "alert": false, "every": "30s", "events": [
    {"_times": 20, "Computer": "app-02", "User": "alice", "CommandLine": "journalctl -u nginx | head -n 50"}
  ]}
]
```

`app-02` shows one habit and stays below 3. The [filter](https://detection.studio/docs/filtering) needs both the service account and a build host, so a stolen `svc_ansible` password used on `app-01` still counts.

> [!FIELD] Splunk Threat Research, 2023
> ESCU's [Windows Common Abused Cmd Shell Risk Behavior](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_common_abused_cmd_shell_risk_behavior.yml) fires on four or more distinct rules per host and notes production may need more.

Sigma has no standard field for the matched rule. Splunk output sets `event_type` to the rule name, so `dc(event_type)` works, and [risk-based alerting](#risk-based-alerting) does the same job. ES|QL joins the base rules with `or` and sets no such field, so on Elastic emit each base rule as a building block rule (`generate: true`) and count distinct `kibana.alert.rule.name` per `host.name` in `.alerts-security.alerts-*`.

Take the window from the attacker's tempo ([machine-speed sessions](https://detection.studio/docs/deeper/machine-speed)). For the threshold, run the correlation with `gte: 1` for a month and alert one above the busiest legitimate host. Splunk and ES|QL count in fixed buckets. A burst from 10:28 to 10:33 splits in two unless a second correlation uses a 2-hour window.

## Risk-based alerting

[Risk-based alerting](https://github.com/splunk/rba) (RBA) fires when one host or user collects enough risk or enough distinct rules in a window. Behaviour rules write scored risk events against that object, and a risk incident rule adds them up. RBA is a feature of Splunk Enterprise Security, a separate product from Splunk Enterprise. Enterprise Security 8 calls risk events [intermediate findings](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/findings) and notables findings.

Map Sigma's `level` to a score. Splunk's [contentctl](https://github.com/splunk/contentctl) derives severity from a score with these bands, so read them in reverse.

| Sigma `level` | Risk score | Treatment |
|---|---|---|
| `informational` | 0 to 20 | Risk only, often skipped |
| `low` | 21 to 40 | Risk only |
| `medium` | 41 to 60 | Risk only, the bulk of behaviour rules |
| `high` | 61 to 80 | Risk, and a finding if it fires alone |
| `critical` | 81 to 100 | Finding immediately |

Add the risk action as per-rule keys in the Splunk guide's [`splunk.yml`](https://detection.studio/docs/splunk#ship-as-savedsearchesconf). This stanza is hand-written in the shape contentctl generates for ESCU detections.

```ini [savedsearches.conf (hand-written)]
[Certutil download]
action.risk = 1
action.risk.param._risk_message = certutil downloaded a file on $dest$ as $user$
action.risk.param._risk = [{"risk_object_field": "dest", "risk_object_type": "system", "risk_score": 50}, {"risk_object_field": "user", "risk_object_type": "user", "risk_score": 50}, {"threat_object_field": "process", "threat_object_type": "process"}]
```

One rule firing a hundred times can still cross the threshold alone. Adopt the RBA community's [score stacking limit](https://github.com/splunk/rba/blob/main/docs/searches/limit_score_stacking.md), or count distinct rules instead of summing scores.

<RiskExplorer />

> [!TIP] Stop the sliding-window repeats
> A rolling window fires the same host again as risk events arrive and age out. The RBA community's [deduplication method](https://github.com/splunk/rba/blob/main/docs/searches/deduplicate_notables.md) records `alert=yes` or `alert=no` per entity in a lookup and lets a finding through only when something about that entity changed.

> [!TIP] Score threat objects by rarity
> A command line seen on one laptop deserves more points than one seen on 400 servers. The [threat object prevalence](https://github.com/splunk/rba/blob/main/docs/searches/threat_object_prevalence.md) search runs `| from datamodel Risk.All_Risk` over at least 7 days and counts users, hosts and rules per threat object, so the incident rule can weight rare objects up.

## Backend support

Splunk and SQLite convert ordered sequences, ES|QL refuses them, and the Kusto backends fail on any correlation with "Backend does not support correlation rules". The table records what these docs reproduced with the backend versions the Studio pins. On a target that refuses a type, convert the base rule and do the counting in the platform's own scheduled query, such as a KQL `summarize` by the group field in a Sentinel analytics rule.

| Target | Counts (`event_count`, `value_count`) | [Volume](https://detection.studio/docs/thresholds) (`value_sum`, `value_avg`, `value_percentile`) | `temporal` | `temporal_ordered` |
| --- | --- | --- | --- | --- |
| [Splunk](https://detection.studio/docs/deeper/spraying#spray-followed-by-a-success) | Converts | Refused | Converts | Converts |
| ES\|QL | Converts | Refused | Converts | Refused |
| [ElastAlert](https://detection.studio/docs/elastic#converting-for-elastalert) | One base rule only, no `lt` or `lte` | Refused | Refused | Refused |
| [CrowdStrike LogScale](https://detection.studio/docs/crowdstrike) | Converts | Converts | Converts | Refused |
| [Grafana Loki](https://detection.studio/docs/loki#correlation-rules) | Converts to a metric query, though `-f ruler` output is broken in backend 0.17.0 | Converts | Converts | Refused |
| [SQLite](https://detection.studio/docs/sqlite#spray-as-a-correlation-rule) | Converts | Converts | Converts | Converts |
| [ClickHouse](https://detection.studio/docs/datalake) | Converts without the `timespan` | Converts without the `timespan` | Converts | Converts without checking the order |
| [Athena](https://detection.studio/docs/datalake) | `event_count` only | Refused | Refused | Refused |
| [Sentinel](https://detection.studio/docs/sentinel#known-limits), [Defender](https://detection.studio/docs/defender), [Google SecOps](https://detection.studio/docs/secops), Databricks | Refused | Refused | Refused | Refused |

ClickHouse's converted counts cover every row in the table. Add a time filter that matches the `timespan` before you schedule one, and compare `first_event` between the two rules yourself where the order matters.

The [Studio](https://detection.studio/docs/studio#sample-data-and-evaluation) counts events in a sliding window, so it alerts on a burst that Splunk's and ES|QL's fixed buckets split in two. Before you set a threshold, run it over your own logs on the target, or in [SQLite](https://detection.studio/docs/sqlite) with exported events loaded into one table.

## References

- [Sigma: Correlation rules](https://sigmahq.io/docs/meta/correlations.html)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Sysdig: AI agent at the wheel](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
- [Elastic: About building block rules](https://www.elastic.co/guide/en/security/current/building-block-rule.html)
- [Splunk ES 8: Findings and intermediate findings](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.0/findings)
- [Splunk RBA community repository](https://github.com/splunk/rba)
- [Splunk RBA community: Limit score stacking](https://github.com/splunk/rba/blob/main/docs/searches/limit_score_stacking.md)
- [Splunk RBA community: Deduplicate notable events](https://github.com/splunk/rba/blob/main/docs/searches/deduplicate_notables.md)
- [Splunk RBA community: Threat object prevalence](https://github.com/splunk/rba/blob/main/docs/searches/threat_object_prevalence.md)
- [Splunk ESCU: Windows Common Abused Cmd Shell Risk Behavior](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_common_abused_cmd_shell_risk_behavior.yml)
