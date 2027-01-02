# Kubernetes sensors

> Compare what the audit log, Tetragon, Falco and Hubble record when a cluster is attacked, and pick two to start with.

Source: https://detection.studio/docs/labs/kubernetes-sensors

A request to the Kubernetes cluster appears in the audit log. To see which programs ran inside a pod, you'll need another source. Start with Tetragon alongside the audit log. Between them, they recorded all seven attacks in a Labs test.

<LabsSensors />

Treat the results as a starting point. These seven tests are too narrow a sample to rank the sensors, since they included neither a pod escape nor an attack over the network, where Hubble is strongest.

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

Hubble becomes more useful once it reads DNS and HTTP. In a second test it showed the address of a page, the program that asked for it (`curl/8.24.0`) and the server's answer. With HTTPS you get the name and the connection, and the page stays hidden.

## Ordinary work in the same logs

Many of these events are part of a normal day. Labs recorded 30 administrator tasks over half an hour, with no attack among them, and compared the alerts.

| Event | Also caused by |
| --- | --- |
| Secrets listed | Helm, which keeps its own data in secrets |
| Cron job changed | The cluster's own controllers |
| New program started in a container | An administrator who installs a tool to look for a fault |
| Service account token created | The cluster, for nearly every pod |

Rules for the audit log need a list of who may do what. Put your deployment tools and controllers in a [filter file](https://detection.studio/docs/filtering).

- [Kubernetes exec and privileged pods](https://detection.studio/docs/deeper/kubernetes-exec): Write a rule for commands run in a pod and for privileged pods.
- [Labs on Kubernetes](https://detection.studio/docs/labs/kubernetes): See how Labs itself uses Kubernetes.

## References

- [Kubernetes: Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Tetragon](https://github.com/cilium/tetragon)
- [Falco](https://github.com/falcosecurity/falco)
- [Hubble](https://github.com/cilium/hubble)
