---
icon: labs
title: Labs overview
description: Labs runs real attacks on throwaway machines, keeps every event they log and checks which Sigma rules match.
---

If a rule misses a test, how can you tell whether the machine logged the action in the first place? Labs runs an attack on a fresh machine, collects the events and checks them against every Sigma rule. Compare runs to see which logging setting records the action and which rule picks it up.

<Flow title="From an attack to an answer" :steps="[
  { label: 'Attack test', kind: 'action', sub: 'Atomic Red Team' },
  { label: 'Fresh machine', kind: 'host', sub: 'one logging setup', via: 'runs on' },
  { label: 'Audit logs', kind: 'store', sub: 'each event kept', via: 'writes' },
  { label: 'Sigma rules', kind: 'file', via: 'read by', icon: 'rule' },
  { label: 'Result', kind: 'state', sub: 'matched or not', via: 'gives', accent: true },
]" />

To repeat a test with different logging settings, you need to know that the first run hasn't left anything on the machine that might change what gets recorded the next time you try it. Labs starts afresh each time.

You describe the test in a short file and a program in the Kubernetes cluster starts a machine for the run. Once the test finishes, the program saves the logs and deletes the machine.

<Cards>
<Card href="/docs/labs/kubernetes">Follow one run through the cluster, with no Kubernetes knowledge needed.</Card>
<Card title="Recorded tests" icon="labs" href="/labs">Open a recorded attack, its film and the events it logged.</Card>
</Cards>

## Recorded so far

The published set has {labs:tests} tests for {labs:techniques} ATT&CK techniques, recorded in {labs:runs} runs. Pick a number to open those tests.

<LabsTactics />

Open a test with several runs to see how the evidence changes when you repeat the same attack on another system or switch on a different log. Most tests have more than one run.

<LabsTable name="systems" />

These figures are counted from the published recordings each time the site is built.

## Questions a log can answer

Suppose a test finishes without an alert. Labs keeps the events alongside the result, so you can work through the three checks in the diagram. If you find a match, you'll need to follow the alert through your own SIEM to see whether it reached an analyst.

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
| Which log comes first? | [Logs to enable first](/docs/labs/log-order) |
| How much Sysmon is enough? | [Sysmon volume](/docs/labs/sysmon) |
| Which files should auditd watch? | [auditd for daily use](/docs/labs/auditd) |
| What does a cluster log? | [Kubernetes sensors](/docs/labs/kubernetes-sensors) |
| What stays out of the logs? | [Blind spots](/docs/labs/blind-spots) |
| Does Elasticsearch read the rule as written? | [Sigma on Elasticsearch](/docs/labs/engines) |

## Limits of the results

Comparing the same test under different logging settings helps you decide what to collect. The results tell you how the rules performed on those recordings. How often they'd catch an intrusion in your own environment also depends on the activity you face and the events your machines send.

- The machines have no users, so a count of false alarms from Labs says little about your network.
- The tests are public and known in advance. Many of Labs' own rules were written after reading these recordings.
- A match means that a rule's conditions fit an event. [Reading a result](/docs/labs/results) explains why that is less than a detection.
