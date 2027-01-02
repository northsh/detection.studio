var e=`---
icon: cloud
title: Labs on Kubernetes
description: Follow a Labs run through Kubernetes, from a short file to a fresh machine, saved logs and a clean cluster.
---

When you ask Labs to run a test, Kubernetes keeps track of the request. A small program called an operator works through the list of runs. Each attack takes place on a separate virtual machine.

<LabsRun />

## Kubernetes terms

The sections below use four Kubernetes terms.

| Term | Meaning here |
| --- | --- |
| Cluster | The computers that Kubernetes manages as one |
| Custom resource | A kind of record you add to Kubernetes. Labs adds \`LabCollectionRun\`, one per run |
| Operator | A program that reads those records and does what they ask. It writes the progress back into the record |
| Job | A task that Kubernetes starts once and lets finish. Labs uses one to drive each machine |

## Ask for a run

A run is a short file that names a test, a system and a logging setup. This one records a scheduled task test on Windows 11 with the audit policy switched on.

\`\`\`yaml [run.yaml]
apiVersion: labs.north.sh/v1alpha1
kind: LabCollectionRun
metadata:
  name: scheduled-task
spec:
  platform: windows
  mode: scripted
  system: windows-11
  telemetry: audit
  ttlMinutes: 60
  atomics:
    - technique: T1053.005
      tests: [1]
\`\`\`

| Field | Sets |
| --- | --- |
| \`system\` | The operating system to start |
| \`telemetry\` | The logging setup, such as \`stock\` for Windows as installed or \`audit\` for the audit policy and PowerShell logging |
| \`ttlMinutes\` | The time limit. The operator allows 180 minutes at most |
| \`atomics\` | The tests, by ATT&CK technique and number in [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) |

> [!NOTE] The operator isn't published yet
> You can read how it works here and open the recordings it made, but you can't install it. To run the same attacks yourself, use the commands under Reproduce on each [recorded test](/labs).

## From file to logs

Follow the handover from the operator to the Job. The operator manages the lifetime of the virtual machine, while the Job talks to it during the test.

\`\`\`mermaid [Who talks to whom]
sequenceDiagram
  participant You
  participant K as Kubernetes
  participant O as Operator
  participant J as Job
  participant M as Machine
  You->>K: save run.yaml
  O->>K: read new runs
  O->>M: start
  O->>J: start
  O->>K: status Running
  J->>M: run the test
  M-->>J: logs
  J->>K: store the logs
  O->>M: delete
  O->>K: status Succeeded
\`\`\`

Kubernetes holds the state of every run. If the operator restarts, it reads the records again and carries on with the machines that are still there.

## Status of a run

The record shows one phase at a time. \`Deleting\` comes before the final result, so a run that says \`Succeeded\` has no machine left.

\`\`\`mermaid [Phases of a run]
stateDiagram-v2
  [*] --> Pending
  Pending --> Refused: not allowed
  Pending --> Running: machine started
  Running --> Deleting: done or out of time
  Deleting --> Succeeded
  Deleting --> Failed
  Deleting --> Expired
\`\`\`

| Phase | Meaning |
| --- | --- |
| \`Pending\` | Waiting for a free place or for the machine to start. \`message\` has the reason |
| \`Refused\` | The file asks for something the operator doesn't do, such as an unknown system |
| \`Running\` | The test is running, or its logs are being copied |
| \`Deleting\` | The machine is being removed |
| \`Succeeded\` | The logs are stored |
| \`Failed\` | The run ended without usable logs |
| \`Expired\` | The time limit passed first |

## A new machine each time

An attack changes the machine it runs on. A leftover account or a stopped log service would spoil the next test, so machines aren't used for a second run.

<Flow title="One Linux machine and its way out" :steps="[
  { label: 'Job', kind: 'process', sub: 'signs in over SSH', group: 'Kubernetes cluster' },
  { label: 'Virtual machine', kind: 'host', sub: 'fresh disk, no passwords', via: 'runs the test', accent: true, group: 'Kubernetes cluster' },
  { label: 'Gate', kind: 'decision', sub: 'public web addresses only', via: 'each connection', group: 'Kubernetes cluster' },
  { label: 'Internet', kind: 'service', sub: 'test downloads', via: 'HTTP, HTTPS' },
]" />

The machine depends on the system under test.

| System | Machine |
| --- | --- |
| Linux | A virtual machine inside a pod of the cluster, with its disk thrown away afterwards |
| Windows | A rented virtual machine, deleted after the run |
| macOS | A fresh copy of a virtual machine on a Mac, started outside the cluster |

A rented machine costs money until it is gone. The operator removes it when the Job ends or the deadline passes, a clean-up task looks for forgotten ones every ten minutes, and the machine switches itself off at the deadline.

The test has administrator rights on its machine, so the machine gets no secrets. It holds no password for the cluster or the log storage. The Job fetches the logs instead of the machine sending them.

## References

- [Kubernetes: Custom resources](https://kubernetes.io/docs/concepts/extend-kubernetes/api-extension/custom-resources/)
- [Kubernetes: Operator pattern](https://kubernetes.io/docs/concepts/extend-kubernetes/operator/)
- [Kubernetes: Jobs](https://kubernetes.io/docs/concepts/workloads/controllers/job/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
`;export{e as default};
//# sourceMappingURL=kubernetes-CDNUIvcr.js.map