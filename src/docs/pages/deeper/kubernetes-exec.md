---
icon: cloud
title: Kubernetes exec and privileged pods
description: Catch kubectl exec into running pods and privileged pod creation in Kubernetes audit logs, including exec over WebSockets.
badges: ["T1609", "T1611", "kubernetes / audit", "filters"]
attack: ["T1609", "T1611"]
---

> [!TIP] Do this
> 1. Match `pods/exec` and `pods/attach` with verb `create` or `get`. Recent kubectl versions exec over WebSockets, which the audit log records as `get`.
> 2. Log pod creation at the `Request` level in your audit policy, or `requestObject` is empty and no privileged-pod rule can see `securityContext`.
> 3. Exclude your CI service account and the on-call break-glass group in a [filter file](/docs/pipelines/filters), by `user.username` and `user.groups`.

An attacker with a stolen kubeconfig, or a service account token lifted from a compromised pod, has two quick routes to more access. `kubectl exec` drops them into an existing container with whatever secrets and network reach it has. Creating a pod with `privileged: true`, `hostPID` or a `hostPath` mount of `/` gets them root on the node, and from there every pod on it. Both are in Microsoft's [Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/), and ATT&CK files them as [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) and [T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/).

The API server's audit log records both, with the fields below. Managed clusters ship it to CloudWatch Logs (EKS), Cloud Logging (GKE) or a diagnostic setting (AKS), and you have to turn it on for EKS and AKS.

| Field | Exec | Privileged pod |
| --- | --- | --- |
| `verb` | `create` over SPDY, `get` over WebSockets | `create` |
| `objectRef.resource`, `objectRef.subresource` | `pods`, `exec` | `pods`, none |
| `requestURI` | `/api/v1/namespaces/<ns>/pods/<pod>/exec?command=sh...` | `/api/v1/namespaces/<ns>/pods` |
| `requestObject` | none | The pod spec, only at the `Request` level or above |

## SigmaHQ's exec rule

SigmaHQ's [Potential Remote Command Execution In Pod Container](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_exec_into_container.yml) matches `create` on `pods/exec`. Run it against an incident responder and an attacker who both use a current kubectl.

```sigma live targets="splunk,esql@ecs_kubernetes" focus="7-10"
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

The WebSocket exec gets through. SPDY sent exec as an HTTP `POST`, which maps to the `create` verb, but the WebSocket handshake is a `GET`, and kubectl now prefers WebSockets. Kubernetes 1.35 added the `AuthorizePodWebsocketUpgradeCreatePermission` feature gate so that RBAC still demands `create` for these upgrades, yet the audit event keeps the request's own verb. Before reading on, try to change the rule so both execs match and the pod listing does not.

## The fixed rule

Matching the subresource with either verb fixes it, and adding `attach` and `portforward` covers the two other ways into a running pod. Privileged pod creation goes in the same rule, because the response and the filter are the same for both. SigmaHQ's [Privileged Container Deployed](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_privileged_pod_creation.yml) matches a `capabilities` field that real audit events do not have, so this rule reads the pod spec in `requestObject` instead. The paths cross the `containers` array, which the evaluator searches element by element.

```yaml pipeline target="esql"
name: Elastic Kubernetes audit request objects
priority: 100
transformations:
  - id: k8s_request_object
    type: field_name_mapping
    mapping:
      requestObject.spec.containers.securityContext.privileged: kubernetes.audit.requestObject.spec.containers.securityContext.privileged
      requestObject.spec.hostPID: kubernetes.audit.requestObject.spec.hostPID
```

```sigma live targets="splunk,esql@ecs_kubernetes" focus="8-21"
title: Exec into a pod or privileged pod created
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
  selection_pod:
    verb: create
    objectRef.resource: pods
  selection_privileged:
    - requestObject.spec.containers.securityContext.privileged: true
    - requestObject.spec.hostPID: true
  condition: selection_exec or (selection_pod and selection_privileged)
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker execs into the payments pod over SPDY with an old kubectl", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": true, "_note": "The same attacker execs over WebSockets with a current kubectl", "kind": "Event", "verb": "get", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": true, "_note": "The attacker creates a privileged pod that shares the node's process namespace", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "namespace": "default", "name": "debug-node"}, "requestObject": {"spec": {"hostPID": true, "containers": [{"name": "shell", "image": "alpine:3.20", "securityContext": {"privileged": true}}]}}},
  {"_expect": false, "_note": "A deployment creates an ordinary web pod", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:replicaset-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "pods", "namespace": "payments", "name": "payments-api-8a1c"}, "requestObject": {"spec": {"containers": [{"name": "api", "image": "registry.example.com/payments-api:4.2", "securityContext": {"privileged": false}}, {"name": "proxy", "image": "registry.example.com/proxy:1.9"}]}}},
  {"_expect": false, "_note": "A dashboard lists the pods in payments", "kind": "Event", "verb": "list", "user": {"username": "system:serviceaccount:monitoring:dashboard", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.10"], "objectRef": {"resource": "pods", "namespace": "payments"}}
]
```

Look at the Splunk tab before you deploy it. The converter writes `requestObject.spec.containers.securityContext.privileged`, while Splunk's JSON extraction names that field `requestObject.spec.containers{}.securityContext.privileged`, so add a `field_name_mapping` for your Splunk index the same way the ES|QL pipeline above does for Elastic's `kubernetes.audit.*` fields. Without it the privileged half of the rule matches nothing and never errors.

## Expected exec and privileged pods

Two groups exec into pods for good reasons: your CI or GitOps controller during migrations, and on-call engineers during an incident. DaemonSets for logging, CNI and node monitoring create privileged pods in `kube-system` on every node. Exclude them by identity, never by namespace alone, because an attacker who can create pods in `kube-system` is exactly the case this rule exists for.

```yaml filter focus="8-15"
title: Contoso cluster operators and node agents
logsource:
  category: application
  product: kubernetes
  service: audit
filter:
  rules:
    - 8f3a1c6d-4e2b-4a97-b5d0-1e6f7a8b9c24 # Exec into a pod or privileged pod created
  selection_daemonset:
    user.username: 'system:serviceaccount:kube-system:daemon-set-controller'
    objectRef.namespace: kube-system
  selection_ci:
    user.username: 'system:serviceaccount:argocd:argocd-application-controller'
  condition: not 1 of selection_*
```

I leave the on-call group out of this filter on purpose. An engineer exec-ing into production should raise a low-priority ticket that someone reads, and if your team runs `kubectl exec` dozens of times a day, the alert volume is telling you to build a debug workflow with ephemeral containers instead.

## Severity and blind spots

I run exec at medium and privileged pod creation at high. The rule only sees what the audit policy records, and the default policies on managed clusters often log pods at the `Metadata` level, which keeps the verb and `objectRef` but drops `requestObject`. Check yours before trusting the privileged half. It also misses an attacker who already runs code on a node, because `crictl exec` or `nsenter` there never touches the API server. Runtime sensors such as Falco or Tetragon cover that gap.

## References

- [SigmaHQ: Potential Remote Command Execution In Pod Container](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_exec_into_container.yml)
- [SigmaHQ: Privileged Container Deployed](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_privileged_pod_creation.yml)
- [SigmaHQ: Container With A hostPath Mount Created](https://github.com/SigmaHQ/sigma/blob/master/rules/application/kubernetes/audit/kubernetes_audit_hostpath_mount.yml)
- [Kubernetes: AuthorizePodWebsocketUpgradeCreatePermission feature gate](https://github.com/kubernetes/website/blob/main/content/en/docs/reference/command-line-tools-reference/feature-gates/AuthorizePodWebsocketUpgradeCreatePermission.md)
- [Kubernetes: Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Microsoft: Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/)
- [ATT&CK T1609: Container Administration Command](https://attack.mitre.org/techniques/T1609/)
