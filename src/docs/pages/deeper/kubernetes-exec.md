---
icon: cloud
title: Kubernetes exec and privileged pods
description: Catch kubectl exec into running pods and privileged pod creation in Kubernetes audit logs, including exec over WebSockets.
badges: ["T1609", "T1611", "kubernetes / audit", "filters"]
attack: ["T1609", "T1611"]
---

> [!TIP] Page summary
> - Match `pods/exec` and `pods/attach` with verb `create` or `get`. Recent kubectl versions exec over WebSockets, which the audit log records as `get`.
> - Alert on privileged specs in DaemonSets, Deployments, Jobs and CronJobs as well as pods, and on `pods/ephemeralcontainers` writes from `kubectl debug`.
> - Log pod and workload creation at the `Request` level in your audit policy, or `requestObject` is empty and a privileged-pod rule cannot see `securityContext`.
> - Exclude your CI service account in a [filter file](/docs/filtering), by `user.username`.

A stolen kubeconfig or a service account token from a compromised pod gives an attacker whatever permissions that identity holds. To find out which resources that identity reached, look for requests to run commands in existing containers and for new workloads that could expose the node itself.

With `kubectl exec`, someone can use the secrets and network access available inside the container. A new pod with `privileged: true`, `hostPID` or a `hostPath` mount of `/` deserves separate investigation. Depending on the configuration, it may give the caller root access to the node and put the other pods on it at risk.

Microsoft describes both operations in its [Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/). ATT&CK lists them as [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) and [T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/).

With auditing enabled, look for these requests in the API server's audit log. Check the fields in the table against an event from your cluster before relying on either part of the rule.

On a managed cluster, look in CloudWatch Logs for EKS, Cloud Logging for GKE or the diagnostic setting for AKS. You'll need to enable audit logging on EKS and AKS.

| Field | Exec | Privileged pod |
| --- | --- | --- |
| `verb` | `create` over SPDY, `get` over WebSockets | `create` |
| `objectRef.resource`, `objectRef.subresource` | `pods`, `exec` | `pods`, none |
| `requestURI` | `/api/v1/namespaces/<ns>/pods/<pod>/exec?command=sh...` | `/api/v1/namespaces/<ns>/pods` |
| `requestObject` | none | The pod spec, only at the `Request` level or above |

> [!WARNING] GKE records exec in another shape
> The rules on this page match nothing in raw GKE logs until your ingest maps the fields. They read the native Kubernetes ones. Cloud Logging wraps each event in a Cloud Audit Logs entry without `verb` or `objectRef`. An exec arrives with `protoPayload.methodName` set to `io.k8s.core.v1.pods.exec.create` and the pod's path in `protoPayload.resourceName`, as the test events in [Panther's GKE exec rule](https://github.com/panther-labs/panther-analysis/blob/main/rules/gcp_k8s_rules/gcp_k8s_exec_into_pod.yml) show.

## Logs to collect

<LogsToCollect />

<Cards>
<Card href="/docs/labs/kubernetes-sensors">The audit log beside Tetragon, Falco and Hubble, in seven recorded attacks.</Card>
</Cards>

## SigmaHQ's exec rule

SigmaHQ's [Potential Remote Command Execution In Pod Container](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_exec_into_container.yml) matches `create` on `pods/exec`. Run it against an attacker who uses an old kubectl and then a current one.

```sigma live exercise focus="7-10"
title: Exec into a pod
logsource:
  category: application
  product: kubernetes
  service: audit
detection:
  selection:
    verb: create
    objectRef.resource: pods
    objectRef.subresource: exec
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker execs into the payments pod over SPDY with an old kubectl", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}, "requestURI": "/api/v1/namespaces/payments/pods/payments-api-7d9f/exec?command=sh&stdin=true&tty=true"},
  {"_expect": true, "_note": "The same attacker execs over WebSockets with a current kubectl", "kind": "Event", "verb": "get", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}, "requestURI": "/api/v1/namespaces/payments/pods/payments-api-7d9f/exec?command=sh&stdin=true&tty=true"},
  {"_expect": false, "_note": "A dashboard lists the pods in payments", "kind": "Event", "verb": "list", "user": {"username": "system:serviceaccount:monitoring:dashboard", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.10"], "objectRef": {"resource": "pods", "namespace": "payments"}, "requestURI": "/api/v1/namespaces/payments/pods"}
]
```

The WebSocket exec gets through. Its handshake is a `GET` and the audit log records it with the `get` verb. SPDY sent exec as an HTTP `POST`, which maps to `create`, and kubectl now prefers WebSockets. Before Kubernetes 1.35, RBAC accepted `get` on `pods/exec` for that handshake. The `AuthorizePodWebsocketUpgradeCreatePermission` feature gate now demands `create` as well, yet the audit event keeps the request's own verb. Before reading on, try to change the rule so both execs match and the pod listing does not.

## How to fix it

> [!SUCCESS]- Show the answer
> Match the subresource with either verb. Adding `attach` and `portforward` covers the two other ways into a running pod. `kubectl debug` adds an ephemeral container to a running pod by sending `update` or `patch` to `pods/ephemeralcontainers`. With `--profile=sysadmin` that container runs privileged, so it gets the same treatment as exec.
>
> Put privileged workloads in the same rule. The response and the filter are the same. SigmaHQ's [Privileged Container Deployed](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_privileged_pod_creation.yml) matches a `capabilities` field that real audit events do not have. This rule reads the spec in `requestObject` instead. It checks pods and the workloads that create them. The paths cross the `containers` and `volumes` arrays, which the evaluator searches element by element.
>
> One DaemonSet raises one alert instead of one per node, because the rule fires on the workload's `create` and skips the pods, ReplicaSets and Jobs that the controllers make from it. A pod made by the DaemonSet controller carries the controller's identity, while the `create` on the DaemonSet carries the user who asked for it.

```sigma live focus="8-63"
title: Exec into a pod or privileged workload created
id: 8f3a1c6d-4e2b-4a97-b5d0-1e6f7a8b9c24
logsource:
  category: application
  product: kubernetes
  service: audit
detection:
  selection_exec:
    verb:
      - create
      - get
    objectRef.resource: pods
    objectRef.subresource:
      - exec
      - attach
      - portforward
  selection_debug:
    verb:
      - update
      - patch
    objectRef.resource: pods
    objectRef.subresource: ephemeralcontainers
  selection_create:
    verb: create
    objectRef.resource:
      - pods
      - daemonsets
      - deployments
      - statefulsets
      - replicasets
      - jobs
      - cronjobs
  selection_privileged:
    - requestObject.spec.containers.securityContext.privileged: true
    - requestObject.spec.initContainers.securityContext.privileged: true
    - requestObject.spec.hostPID: true
    - requestObject.spec.hostNetwork: true
    - requestObject.spec.volumes.hostPath.path|startswith: '/'
    - requestObject.spec.template.spec.containers.securityContext.privileged: true
    - requestObject.spec.template.spec.initContainers.securityContext.privileged: true
    - requestObject.spec.template.spec.hostPID: true
    - requestObject.spec.template.spec.hostNetwork: true
    - requestObject.spec.template.spec.volumes.hostPath.path|startswith: '/'
    - requestObject.spec.jobTemplate.spec.template.spec.containers.securityContext.privileged: true
    - requestObject.spec.jobTemplate.spec.template.spec.initContainers.securityContext.privileged: true
    - requestObject.spec.jobTemplate.spec.template.spec.hostPID: true
    - requestObject.spec.jobTemplate.spec.template.spec.hostNetwork: true
    - requestObject.spec.jobTemplate.spec.template.spec.volumes.hostPath.path|startswith: '/'
  filter_controllers:
    objectRef.resource:
      - pods
      - replicasets
      - jobs
    user.username:
      - system:serviceaccount:kube-system:deployment-controller
      - system:serviceaccount:kube-system:cronjob-controller
      - system:serviceaccount:kube-system:daemon-set-controller
      - system:serviceaccount:kube-system:replicaset-controller
      - system:serviceaccount:kube-system:statefulset-controller
      - system:serviceaccount:kube-system:job-controller
  condition: selection_exec or selection_debug or (selection_create and selection_privileged and not filter_controllers)
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker execs into the payments pod over SPDY with an old kubectl", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": true, "_note": "The same attacker execs over WebSockets with a current kubectl", "kind": "Event", "verb": "get", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": true, "_note": "The attacker creates a privileged pod that shares the node's process namespace", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "namespace": "default", "name": "debug-node"}, "requestObject": {"spec": {"hostPID": true, "containers": [{"name": "shell", "image": "alpine:3.20", "securityContext": {"privileged": true}}]}}},
  {"_expect": true, "_note": "The attacker creates a DaemonSet that mounts each node's root filesystem", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "daemonsets", "namespace": "kube-system", "name": "node-metrics"}, "requestObject": {"spec": {"template": {"spec": {"containers": [{"name": "agent", "image": "alpine:3.20"}], "volumes": [{"name": "root", "hostPath": {"path": "/"}}]}}}}},
  {"_expect": true, "_note": "The attacker runs kubectl debug with the sysadmin profile on a running pod", "kind": "Event", "verb": "patch", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": false, "_note": "A deployment creates an ordinary web pod", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:replicaset-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "pods", "namespace": "payments", "name": "payments-api-8a1c"}, "requestObject": {"spec": {"containers": [{"name": "api", "image": "registry.example.com/payments-api:4.2", "securityContext": {"privileged": false}}, {"name": "proxy", "image": "registry.example.com/proxy:1.9"}], "volumes": [{"name": "cache", "emptyDir": {}}]}}},
  {"_expect": false, "_note": "The DaemonSet controller creates the attacker's pod, already caught on the DaemonSet itself", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:daemon-set-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "pods", "namespace": "kube-system", "name": "node-metrics-x7k2p"}, "requestObject": {"spec": {"containers": [{"name": "agent", "image": "alpine:3.20"}], "volumes": [{"name": "root", "hostPath": {"path": "/"}}]}}},
  {"_expect": false, "_note": "The Deployment controller creates the ReplicaSet of a privileged Deployment that already alerted", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:deployment-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "replicasets", "namespace": "default", "name": "debug-node-6c9d"}, "requestObject": {"spec": {"template": {"spec": {"hostPID": true, "containers": [{"name": "shell", "image": "alpine:3.20", "securityContext": {"privileged": true}}]}}}}},
  {"_expect": false, "_note": "A dashboard lists the pods in payments", "kind": "Event", "verb": "list", "user": {"username": "system:serviceaccount:monitoring:dashboard", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.10"], "objectRef": {"resource": "pods", "namespace": "payments"}}
]
```
```yaml pipeline target="esql"
name: Elastic Kubernetes audit request objects
priority: 100
transformations:
  - id: k8s_request_object
    type: field_name_prefix_mapping
    mapping:
      requestObject.: kubernetes.audit.requestObject.
```

If the rule picks up exec sessions in Splunk but misses privileged workloads, check how Splunk extracted the arrays. Compare the two field names below. A pair of braces is enough to stop the privileged half of the rule matching without raising an error.

```text
requestObject.spec.containers.securityContext.privileged    # converter
requestObject.spec.containers{}.securityContext.privileged  # Splunk
```

Add a `field_name_mapping` for your Splunk index the same way the ES|QL pipeline above adds Elastic's `kubernetes.audit.` prefix.

## Expected exec and privileged pods

Two groups exec into pods for good reasons: your CI or GitOps controller during migrations, and on-call engineers during an incident. DaemonSets for logging, CNI and node monitoring create privileged pods in `kube-system` on every node. The rule already excludes the built-in controllers. Their pods are copies of a workload whose `create` this rule already saw with the real user's name on it. Excluding by namespace is unsafe. The attacker's DaemonSet above runs in `kube-system` too.

```yaml [filters/cluster-operators.yml]
title: Contoso GitOps controller
logsource:
  category: application
  product: kubernetes
  service: audit
filter:
  rules:
    - 8f3a1c6d-4e2b-4a97-b5d0-1e6f7a8b9c24 # Exec into a pod or privileged workload created
  selection:
    user.username: 'system:serviceaccount:argocd:argocd-application-controller'
  condition: not selection
```

Excluding the built-in controllers is safe only because the rule watches the workload objects too. If you drop `daemonsets` or `jobs` from `selection_create` to cut noise, `filter_controllers` turns into the bypass. Their privileged pods arrive under a controller's name. The Argo CD exclusion has the same weakness one level up. Anyone who can merge to the repository it syncs can ship a privileged DaemonSet, so its privileged workloads are better alerted at low severity than dropped.

The on-call group stays out of this filter on purpose. An engineer exec-ing into production should leave a ticket that someone reads. If your team runs `kubectl exec` dozens of times a day, the alert volume is telling you to build a debug workflow with ephemeral containers instead.

## Severity and blind spots

High severity suits the privileged workloads in this combined rule. If your engineers routinely open exec sessions, moving `selection_exec` into a separate rule at medium lets you review those sessions without lowering the severity of the workload alerts.

To check what your rule can see, start with an audit event for a new pod. A policy set to `Metadata` keeps the verb and `objectRef` but drops `requestObject`, so the rule can't inspect the pod specification. Even with that field available, the workload selection matches only `create`. A `patch` that makes an existing Deployment privileged falls outside it.

The audit log has another limit once someone can run code on a node. Neither `crictl exec` nor `nsenter` there needs to contact the API server. A runtime sensor such as Falco or Tetragon can give you evidence of that activity.

<Cards>
<Card href="/docs/deeper/container-escape">What a privileged pod does next on the node.</Card>
</Cards>

## Hunting tips

An AKS cluster that ships only the `kube-audit-admin` diagnostic category drops a current kubectl's exec before it reaches your SIEM. Microsoft's 2023 AKS hunting guide says `kube-audit-admin` cuts volume by excluding all `get` and `list` events, and its exec query filters on `verb == "create"`. A current kubectl execs over WebSockets, which the audit log records as `get`. Ship `kube-audit`, and drop the other `get` events in your collector if the volume is a problem.

The command is in `requestURI`, one `command=` parameter per argument. It's often URL-encoded, so `/bin/sh` can arrive as `%2Fbin%2Fsh`. SigmaHQ's enumeration rule below matches both spellings of each shell and tool. Copy that pattern into the exec rule to raise severity when the command is a shell.

Exec also reaches containers through the kubelet. Elastic's rule for `nodes/proxy` matches the `proxy` subresource of `nodes`, and its triage guide lists `/proxy/exec` and `/proxy/run` in `requestURI` as command execution. A rule that only matches `pods/exec` misses them. Graham Helton's research reports that `get` on `nodes/proxy` is enough to run commands this way, and that a direct connection to the kubelet on port 10250 leaves no `pods/exec` record in the audit log. Alert on any non-system identity using `nodes/proxy`, and review who holds that permission.

## Prevention and testing

Pod Security admission rejects a privileged pod before it runs. Label each application namespace with at least the `baseline` level, then check which identities can exec. On clusters older than 1.35, run the check with `get` too.

```bash
kubectl label namespace shop pod-security.kubernetes.io/enforce=baseline
kubectl auth can-i create pods/exec --namespace shop --as system:serviceaccount:shop:default
```

The [Atomic Red Team test](/docs/detection-as-code/deployment#run-one-atomic-by-hand) starts a `busybox` pod in the `default` namespace and runs `uname` in it. The fixed rule should catch that as an exec.

```powershell
$guid = 'd03bfcd3-ed87-49c8-8880-44bb772dea4b'
Invoke-AtomicTest T1609 -TestGuids $guid
Invoke-AtomicTest T1609 -TestGuids $guid -Cleanup
```

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Kubernetes Potential Enumeration Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_potential_enumeration_activity.yml) | SigmaHQ/sigma | Shells and tools in `requestURI`, plain and URL-encoded, plus scanner user agents (experimental, and check its `responseStatus.code` value against your logs) |
| [Creation Of Pod In System Namespace](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_pod_in_system_namespace.yml) | SigmaHQ/sigma | Any pod created in `kube-system`, where a privileged DaemonSet hides |
| [Potential Sidecar Injection Into Running Deployment](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_sidecar_injection.yml) | SigmaHQ/sigma | A `patch` on a Deployment, the route to a new container without exec |
| [Kubernetes Secrets Enumeration](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_secrets_enumeration.yml) | SigmaHQ/sigma | `list` on secrets, often the next step after exec with a pod's token |
| [Kubernetes Unauthorized or Unauthenticated Access](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_unauthorized_unauthenticated_actions.yml) | SigmaHQ/sigma | 401 and 403 responses from a stolen token probing what it can do |

## References

- [SigmaHQ: Potential Remote Command Execution In Pod Container](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_exec_into_container.yml)
- [SigmaHQ: Privileged Container Deployed](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_privileged_pod_creation.yml)
- [SigmaHQ: Container With A hostPath Mount Created](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_hostpath_mount.yml)
- [Kubernetes: AuthorizePodWebsocketUpgradeCreatePermission feature gate](https://github.com/kubernetes/website/blob/main/content/en/docs/reference/command-line-tools-reference/feature-gates/AuthorizePodWebsocketUpgradeCreatePermission.md)
- [Kubernetes: Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Microsoft: Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/)
- [ATT&CK T1609: Container Administration Command](https://attack.mitre.org/techniques/T1609/)
- [Microsoft MSRC: Azure Kubernetes Service threat hunting](https://www.microsoft.com/en-us/msrc/blog/2023/03/azure-kubernetes-service-aks-threat-hunting)
- [Elastic: Kubernetes API Server Proxying Request to Kubelet rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/kubernetes/privilege_escalation_api_proxy_to_node.toml)
- [Graham Helton: nodes/proxy GET to remote code execution](https://grahamhelton.com/blog/nodes-proxy-rce)
- [Unit 42: Understanding Current Threats to Kubernetes Environments](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/)
