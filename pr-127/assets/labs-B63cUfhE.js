var e=`---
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

You describe the test in a short file. A program in the Kubernetes cluster takes care of the rest, from starting the machine and running the test to saving the logs before it deletes the machine.

<Cards>
<Card href="/docs/labs/kubernetes">Follow one run through the cluster, with no Kubernetes knowledge needed.</Card>
<Card title="Recorded tests" icon="labs" href="/labs">Open a recorded attack, its film and the events it logged.</Card>
</Cards>

## Recorded so far

The published set has {labs:tests} tests for {labs:techniques} ATT&CK techniques, recorded in {labs:runs} runs. Pick a number to open those tests.

<LabsTactics />

Most tests ran more than once, because the same attack leaves different traces on another system or with another logging setup.

<LabsTable name="systems" />

These figures are counted from the published recordings each time the site is built.

## Questions a log can answer

Why was there no alert? Labs keeps the events alongside the result so you can tell which of the three common causes below to investigate.

\`\`\`mermaid [No alert after an attack]
flowchart TD
  A[Attack ran] --> B{{Event in the log?}}
  B -->|no| C[Change the logging]
  B -->|yes| D{{Fields filled in?}}
  D -->|no| E[Fix the collection]
  D -->|yes| F{{Rule matches?}}
  F -->|no| G[Change the rule]
  F -->|yes| H[Check the alert route]
\`\`\`

| Question | Page |
| --- | --- |
| Which log comes first? | [Logs to enable first](/docs/labs/log-order) |
| How much Sysmon is enough? | [Sysmon volume](/docs/labs/sysmon) |
| Which files should auditd watch? | [auditd for daily use](/docs/labs/auditd) |
| What does a cluster log? | [Kubernetes sensors](/docs/labs/kubernetes-sensors) |
| What stays out of the logs? | [Blind spots](/docs/labs/blind-spots) |
| Does Elasticsearch read the rule as written? | [Sigma on Elasticsearch](/docs/labs/engines) |

## Limits of the results

Labs compares logging setups and rules under the same conditions. It doesn't predict how many real intrusions you would catch.

- The machines have no users, so a count of false alarms from Labs says little about your network.
- The tests are public and known in advance. Many of Labs' own rules were written after reading these recordings.
- A match means that a rule's conditions fit an event. [Reading a result](/docs/labs/results) explains why that is less than a detection.
`;export{e as default};
//# sourceMappingURL=labs-B63cUfhE.js.map