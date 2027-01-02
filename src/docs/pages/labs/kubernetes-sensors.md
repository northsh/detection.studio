---
icon: stream
title: Kubernetes sensors
description: Compare what the audit log, Tetragon, Falco and Hubble record when a cluster is attacked, and pick two to start with.
---

A Kubernetes audit entry can tell you which identity made a request to run a command in a pod, but you'll need another source to find out which programs actually ran inside it. Try collecting Tetragon events alongside the audit log. Between them, the two sources recorded all seven attacks in a Labs test.

<LabsSensors />

The mix of tests matters here. If you're trying to decide which source would help you follow a connection across the network, where Hubble is particularly useful, these seven tests tell you very little because none involved an attack over the network. There was no pod escape either.

## API and pod activity

As you read the results, distinguish the request to the cluster from what happened inside the pod. Each leaves evidence in a different log.

<Flow title="Where each sensor listens" :steps="[
  { label: 'Attacker', kind: 'account', sub: 'stolen credentials' },
  { label: 'Cluster API', kind: 'service', sub: 'secrets, jobs, exec', via: 'asks', group: 'Audit log' },
  { label: 'Program in a pod', kind: 'process', sub: 'sh, curl, adduser', via: 'starts', accent: true, group: 'Tetragon, Falco' },
  { label: 'Network', kind: 'service', sub: 'downloads', via: 'connects', group: 'Hubble' },
]" />

| Sensor | Tells you | Doesn't tell you |
| --- | --- | --- |
| Audit log | Who asked the cluster for what | What a command then did in the pod |
| [Tetragon](https://github.com/cilium/tetragon) | Each program that starts in a pod | Requests to the cluster |
| [Falco](https://github.com/falcosecurity/falco) | What its own rules find suspicious | Anything those rules don't describe |
| [Hubble](https://github.com/cilium/hubble) | Which pod talked to which address | Which program did it |

## Hubble with DNS and HTTP

If you're investigating a connection, Hubble can give you more context when it can read DNS and HTTP. In a second test the recording included the page address, the client identifier (`curl/8.24.0`) and the server's response. With HTTPS you can still see the name and the connection, but the page itself stays hidden.

## Ordinary work in the same logs

The same requests and programs turn up during routine administration. To see how much work the alerts would create for an analyst, Labs recorded 30 administrative tasks over half an hour and compared the alerts from that run. There was no attack in the recording.

| Event | Also caused by |
| --- | --- |
| Secrets listed | Helm, which keeps its own data in secrets |
| Cron job changed | The cluster's own controllers |
| New program started in a container | An administrator who installs a tool to look for a fault |
| Service account token created | The cluster, for nearly every pod |

For a rule on the audit log, check which identities normally make the request and what they're allowed to do. Once you've confirmed the expected activity of your deployment tools and controllers, record the exceptions in a [filter file](/docs/filtering).

<Cards>
<Card href="/docs/deeper/kubernetes-exec">Write a rule for commands run in a pod and for privileged pods.</Card>
<Card href="/docs/labs/kubernetes">See how Labs itself uses Kubernetes.</Card>
</Cards>

## References

- [Kubernetes: Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Tetragon](https://github.com/cilium/tetragon)
- [Falco](https://github.com/falcosecurity/falco)
- [Hubble](https://github.com/cilium/hubble)
