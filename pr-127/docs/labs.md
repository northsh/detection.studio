# Labs overview

> Labs runs real attacks on throwaway machines, keeps every event they log and checks which Sigma rules match.

Source: https://detection.studio/docs/labs

Labs checks audit logs. It runs an attack on a fresh machine, collects what the system wrote down, and runs every Sigma rule on those events. You can then see whether an action is logged at all, which setting logs it, and which rule notices.

<Flow title="From an attack to an answer" :steps="[
  { label: 'Attack test', kind: 'action', sub: 'Atomic Red Team' },
  { label: 'Fresh machine', kind: 'host', sub: 'one logging setup', via: 'runs on' },
  { label: 'Audit logs', kind: 'store', sub: 'each event kept', via: 'writes' },
  { label: 'Sigma rules', kind: 'file', via: 'read by', icon: 'rule' },
  { label: 'Result', kind: 'state', sub: 'matched or not', via: 'gives', accent: true },
]" />

Kubernetes does the running. You describe a test in a short file, and a program in the cluster starts the machine, runs the test, saves the logs and deletes the machine.

- [Labs on Kubernetes](https://detection.studio/docs/labs/kubernetes): Follow one run through the cluster, with no Kubernetes knowledge needed.
- [Recorded tests](https://detection.studio/labs): Open a recorded attack, its film and the events it logged.

## Recorded so far

The published set has 1,443 tests for 302 ATT&CK techniques, recorded in 6,945 runs. Pick a number to open those tests.

<LabsTactics />

Most tests ran more than once, because the same attack leaves different traces on another system or with another logging setup.

| System | Tests | Runs | Logging setups |
| --- | --- | --- | --- |
| Windows Server 2022 | 1,071 | 3,158 | 7 |
| Windows 11 | 260 | 1,300 | 5 |
| Windows Server 2025 | 260 | 1,300 | 5 |
| Windows Server 2025 in a domain | 74 | 74 | 1 |
| Domain controller, Windows Server 2022 | 10 | 10 | 1 |
| Ubuntu 24.04 | 327 | 776 | 4 |
| Debian 13 | 109 | 218 | 2 |
| macOS 15 | 109 | 109 | 1 |

These figures are counted from the published recordings each time the site is built.

## Questions a log can answer

A missing alert has three common causes, and each has a different fix. Labs tells them apart by keeping the events as well as the result.

```mermaid [No alert after an attack]
flowchart TD
  A[Attack ran] --> B{{Event in the log?}}
  B -->|no| C[Change the logging]
  B -->|yes| D{{Fields filled in?}}
  D -->|no| E[Fix the collection]
  D -->|yes| F{{Rule matches?}}
  F -->|no| G[Change the rule]
  F -->|yes| H[Check the alert route]
```

| Question | Page |
| --- | --- |
| Which log comes first? | [Logs to enable first](https://detection.studio/docs/labs/log-order) |
| How much Sysmon is enough? | [Sysmon volume](https://detection.studio/docs/labs/sysmon) |
| Which files should auditd watch? | [auditd for daily use](https://detection.studio/docs/labs/auditd) |
| What does a cluster log? | [Kubernetes sensors](https://detection.studio/docs/labs/kubernetes-sensors) |
| What stays out of the logs? | [Blind spots](https://detection.studio/docs/labs/blind-spots) |
| Does Elasticsearch read the rule as written? | [Sigma on Elasticsearch](https://detection.studio/docs/labs/engines) |

## Limits of the results

Labs compares logging setups and rules under the same conditions. It doesn't predict how many real intrusions you would catch.

- The machines have no users, so a count of false alarms from Labs says little about your network.
- The tests are public and known in advance. Many of Labs' own rules were written after reading these recordings.
- A match means that a rule's conditions fit an event. [Reading a result](https://detection.studio/docs/labs/results) explains why that is less than a detection.
