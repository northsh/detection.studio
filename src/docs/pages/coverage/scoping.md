---
icon: target
title: Scoping ATT&CK
description: Scope ATT&CK to the systems you run, the threats against them and the trust boundaries between them, then count which techniques your rules and logs reach.
---

A Kubernetes team can lose marks on an ATT&CK coverage report because it has no rules for Office macros. Meanwhile the team looking after the Windows workstations may get credit for rules it can't run because the logs they depend on fail to reach the SIEM.

Both teams need to know where an intrusion might start and how it could reach the systems they look after. We'll use that path to decide which of the 706 ATT&CK techniques and sub-techniques apply to each team, then compare the rules they've written with the activity their logs can show.

## Systems, threats and boundaries

Find the row closest to your environment and follow it from the boundary an attacker crosses to the telemetry you'd need. Each row gives three example techniques for that segment. Step 3 below produces the full list.

| Environment | Techniques in scope (examples) | Trust boundary an attacker crosses | Telemetry the scope needs |
| --- | --- | --- | --- |
| Windows workstations | T1204.002 Malicious File, T1059.005 Visual Basic, T1003.001 LSASS Memory | User to local administrator, workstation to domain | Sysmon, Security 4688 with command lines, endpoint agent |
| Kubernetes | T1609 Container Administration Command, T1610 Deploy Container, T1611 Escape to Host | Pod to node, service account to API server | Kubernetes audit log, runtime sensor |
| AWS | T1078.004 Cloud Accounts, T1098.001 Additional Cloud Credentials, T1552.005 Cloud Instance Metadata API | Instance role to account, account to organisation | CloudTrail, VPC flow logs |
| SaaS | T1621 Multi-Factor Authentication Request Generation, T1528 Steal Application Access Token, T1114.003 Email Forwarding Rule | Identity provider to application, OAuth consent | Identity provider and application audit logs |
| Linux servers | T1098.004 SSH Authorized Keys, T1053.003 Cron, T1059.004 Unix Shell | SSH login, `sudo` to root | auditd, endpoint agent |

<Cards>
<Card href="/docs/coverage/telemetry">Collect each of these logs with its fields intact.</Card>
</Cards>

## Office macros and Kubernetes

Consider the workstation an administrator uses to manage a Kubernetes cluster. You might reasonably leave T1059.005 Visual Basic and T1204.002 Malicious File out of the cluster's scope because its containers don't open Word documents.

The administrator may well open Word documents on the Windows workstation they use for `kubectl`. That machine also holds a kubeconfig file and a cluster-admin token. If someone compromises that machine through a macro, the first technique you see inside the cluster may be T1609 using the stolen credentials.

Scope by attack path as well as by asset. The macro technique belongs in the workstation segment, with the cluster named as its impact, and the cluster's scope starts at the API server audit log where the stolen token first appears as a `kubectl exec` request from an administrator's workstation address. A scope drawn around assets alone misses every path that enters through a system outside the boundary.

## Eight scoping steps

| Step | Output | Article |
| --- | --- | --- |
| 1. Assets in scope | Segments with their ATT&CK platforms and owners | [Scoping the matrix by estate](#scoping-the-matrix-by-estate) |
| 2. Threats and attack paths | Groups from your threat reports, and the boundaries their paths cross | [Rules against ATT&CK](#rules-against-attck) |
| 3. Applicable techniques | Techniques per segment, with reviewed not-applicable entries | [Scoping the matrix by estate](#scoping-the-matrix-by-estate) |
| 4. Detection scenarios | One behaviour per rule, written as the events it should match | [Behavioural detection](/docs/behaviour) |
| 5. Required telemetry | The log sources and data components each scenario reads | [Choosing sources by technique](#choosing-sources-by-technique) |
| 6. Existing controls | Rules already deployed, counted by status and level | [Counting rules with sigma analyze](#counting-rules-with-sigma-analyze) |
| 7. Evidence of effectiveness | A state per technique, from Applicable to Monitored | [Measuring effectiveness](/docs/coverage/effectiveness) |
| 8. Gaps | Applicable techniques with no rule, no log or no evidence, each with an owner | [Reporting to leadership](/docs/coverage/effectiveness#reporting-to-leadership) |

By the end of step 3 you'll have a list of techniques for each segment. Steps 4 to 6 let you compare what you'd expect to see with the logs and rules you have today. In steps 7 and 8, record the evidence behind each claim and agree who will follow up the gaps.

## Rules against ATT&CK

Compare your rule tags with the groups in your threat reports to find attacker techniques with no rule. `sigma analyze attack` writes an ATT&CK Navigator layer from the `attack.t*` tags on a rule folder, and Navigator exports the second layer.

```bash
sigma analyze attack count rules-layer.json rules/
jq -r '.techniques[].techniqueID' rules-layer.json | sort -u > rules.txt
jq -r '.techniques[].techniqueID' threat-layer.json | sort -u > threat.txt

comm -13 rules.txt threat.txt   # attacker techniques with no rule
comm -23 rules.txt threat.txt   # rules for techniques no tracked group uses
```

Each technique in the first `comm` list needs a rule, or a visit to [Telemetry requirements](/docs/coverage/telemetry) if no log records it. Rules in the second list cost triage time.

## Counting rules with sigma analyze

```bash
sigma analyze attack count layer.json rules/
sigma analyze attack count --min-status test --min-level high layer_high.json rules/
```

The technique count nearly halves once you leave out experimental rules and anything below `high`. sigma-cli 4.2.0 writes these [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layers from the same 281 rules' tags.

| Rules counted | Techniques with a rule |
| --- | --- |
| Every tagged rule | 150 |
| `test` status or better, `high` level or above | 79 |
| Rules on a log source the estate ingests ([`reach.py`](#techniques-your-logs-can-observe)) | 118 |

Every cell in the layer is [Hoped](/docs/coverage/effectiveness#proven-hoped-and-missing) at best. Tags say nothing about logs or tests. Rules tagged with a revoked technique drop out of the layer without a warning, which [`sigma check`](/docs/detection-as-code/testing) catches. In a SigmaHQ clone, `rules-threat-hunting/` and `rules-placeholder/` add more than 140 tagged rules that don't alert, so count `rules/` only.

## Choosing sources by technique

A tag can tell you where a rule fits on the matrix even when the source it needs is missing. In this set of 281 rules, 53 depend on auditd even though the machines in scope don't ship that log. To see how much of the matrix is observable, compare the inventory from [Counting rules with sigma analyze](#counting-rules-with-sigma-analyze) with the logs you receive.

<Flow :steps="[
  { label: 'rules/', kind: 'file', sub: '281 Sigma rules', icon: 'rule' },
  { label: 'sources.yml', kind: 'file', sub: 'logs to ATT&CK data components', via: 'logsource' },
  { label: 'reach.py', kind: 'process', sub: 'joins enterprise-attack.json', via: 'components' },
  { label: 'Report', kind: 'file', sub: 'techniques seen, rules live', via: 'per tactic', accent: true },
]" />

### Defining an in-house log source

<Flow :steps="[
  { label: 'Backstage', kind: 'service', sub: 'admin portal audit log' },
  { label: 'Sigma rule', kind: 'file', sub: 'contoso / backstage_audit', via: 'logsource', icon: 'rule' },
  { label: 'Pipeline', kind: 'file', sub: 'field names and index', via: 'sigma convert' },
  { label: 'Query', kind: 'query', via: 'per target', branches: [
    { label: 'Splunk', kind: 'query', sub: 'index=contoso_audit', icon: 'splunk' },
    { label: 'SQLite', kind: 'query', sub: 'a week of the log', icon: 'sqlite' },
  ] },
]" />

| Key | Names | Example values |
| --- | --- | --- |
| `product` | The system, or the organisation for in-house logs | `windows`, `aws`, `contoso` |
| `service` | One log of that system | `security`, `cloudtrail`, `backstage_audit` |
| `category` | One kind of event across products | `process_creation` (Sysmon 1 and Security 4688) |

An in-house service may write events that Sigma's standard categories don't describe. You can give that source a name of your own, even if it doesn't appear in the [taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md), and use a [pipeline](/docs/data-quality/field-mapping) to point the rule at storage. The rule itself needn't name an index or table.

In the Backstage example below, you're looking for an administrator creating a token with admin scope for someone else ([T1098](https://attack.mitre.org/techniques/T1098/)). Watch how `fieldref` distinguishes a token the administrator creates for their own use.

```sigma live targets="splunk" focus="10-21"
title: Admin API token created for another user in Backstage
id: 4b7f2c91-6d3e-4a58-9f1c-2e8a5d0b7c34
status: test
description: An administrator created an admin-scoped API token on behalf of a different user.
author: Contoso detection engineering
date: 2026-12-18
tags:
  - attack.persistence
  - attack.t1098
logsource:
  product: contoso
  service: backstage_audit
  definition: JSON audit log of the Backstage admin portal, one record per admin action
detection:
  selection:
    action: 'api_token.create'
    scopes|contains: 'admin'
    result: 'success'
  filter_self:
    target_user|fieldref: actor
  condition: selection and not filter_self
falsepositives:
  - Helpdesk staff issuing tokens for service accounts during onboarding
level: high
```
```json events
[
  {"_expect": true, "_note": "alice gives bob an admin token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "bob@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": true, "_note": "Helpdesk issues an admin token for a service account", "action": "api_token.create", "actor": "helpdesk-07@contoso.com", "target_user": "svc-billing@contoso.com", "scopes": "admin:read billing:write", "result": "success"},
  {"_expect": false, "_note": "alice creates an admin token for herself", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "alice@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": false, "_note": "carol gets a read-only reporting token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "carol@contoso.com", "scopes": "reports:read", "result": "success"},
  {"_expect": false, "_note": "The portal refuses the token", "action": "api_token.create", "actor": "dave@contoso.com", "target_user": "erin@contoso.com", "scopes": "admin:write", "result": "denied"}
]
```
```yaml pipeline target="splunk" focus="7-9,17-18"
name: Backstage audit log in Splunk
priority: 100
transformations:
  - id: backstage_fields
    type: field_name_mapping
    mapping:
      actor: actor.email
      target_user: target.email
      src_ip: client.ip
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
  - id: backstage_index
    type: add_condition
    conditions:
      index: contoso_audit
      sourcetype: 'contoso:backstage:audit'
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
```

Splunk's `where` comparison is case-sensitive, so a self-issued token still alerts when its two email addresses differ in case. Convert it from the repository root, then [hunt a week of the log in SQLite](/docs/sqlite#building-the-case-database) for the values Backstage writes.

```bash
sigma convert -t splunk -p examples/coverage/pipelines/backstage_splunk.yml examples/coverage/rules/
```

> [!TASK] Before reading on
> Change `scopes|contains` to `scopes` above and predict which events stop matching.

### Mapping log sources to data components

<Flow :steps="[
  { label: 'Sysmon event 1', kind: 'event', icon: 'microsoft' },
  { label: 'DC0032', kind: 'concept', sub: 'Process Creation', via: 'sources.yml' },
  { label: 'Analytic', kind: 'concept', sub: 'T1059.001 detection strategy', via: 'read by' },
  { label: 'T1059.001', kind: 'concept', sub: 'PowerShell', via: 'observes', accent: true },
]" />

A component mapped to a log that doesn't record it makes techniques look observable when they aren't. Since ATT&CK v18 each technique's detection strategy lists analytics, and each analytic lists the [data components](https://attack.mitre.org/datacomponents/) it reads. Listing [DC0038 Application Log Content](https://attack.mitre.org/datacomponents/DC0038/) for Backstage makes T1621 observable through an analytic written for Okta's `MFAChallengeIssued` event, which is wrong unless Backstage logs MFA prompts.

```yaml [examples/coverage/sources.yml]
sources:
  sysmon:
    sigma: {product: windows, category: [process_creation, network_connection, image_load, process_access, file_event, registry_add, registry_set, registry_event]}
    platforms: [Windows]
    components: [DC0032, DC0082, DC0016, DC0035, DC0039, DC0056, DC0063]
  windows_security:
    sigma: {product: windows, service: security}
    platforms: [Windows, Identity Provider]
    components: [DC0067, DC0088, DC0084, DC0014, DC0010, DC0060, DC0001]
  cloudtrail:
    sigma: {product: aws, service: cloudtrail}
    platforms: [IaaS]
    components: [DC0010, DC0014, DC0067, DC0069, DC0076, DC0073, DC0075, DC0083, DC0090]
  backstage_audit:
    sigma: {product: contoso, service: backstage_audit}
    platforms: [SaaS]
    components: [DC0067, DC0010, DC0006, DC0038]
```

### Techniques your logs can observe

```text
Tactic                 Techniques Seen (any) Seen (all)  Rules  One rule
stealth                       151        125         52     21        14
...
credential-access              68         51         21     19         9
...
reconnaissance                 46          0          0      0         0
all techniques                706        486        196    118        67

53 of 281 rules read a log source we don't ingest:
    53  linux/auditd

Without sysmon, 160 techniques go dark: T1005 T1006 T1011.001 T1018 T1020 T1021 T1021.001 T1021.002 ...
...
Without cloudtrail, 10 techniques go dark: T1082 T1087 T1136.003 T1528 T1555.006 T1556.009 T1578.005 T1666 ...
Without backstage_audit, 9 techniques go dark: T1213.004 T1213.005 T1534 T1621 T1684.001 T1687 T1698 T1699 ...
```

These logs can observe 486 of 706 techniques on the loose count and 196 on the strict one. A technique is "seen (any)" when an analytic for one of the estate's platforms reads any mapped component, and "seen (all)" when every one is mapped. Download the STIX bundle from [mitre/cti](https://github.com/mitre/cti) and run [`reach.py`](https://github.com/northsh/detection.studio/blob/main/examples/coverage/reach.py) from `examples/coverage/`.

```bash
curl -sO https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
python3 reach.py enterprise-attack.json sources.yml rules/
```

To see how much of that estimate depends on one log source, read the "go dark" lines. Losing Sysmon alone would take 160 techniques out of the count.

<Cards>
<Card href="/docs/data-quality/validation">Check that each source in sources.yml arrives with the fields the rules read.</Card>
</Cards>

### Components of one analytic

| Component | Event in the analytic | Mapped in `sources.yml` |
| --- | --- | --- |
| DC0035 Process Access | Sysmon 10 | sysmon |
| DC0032 Process Creation | Sysmon 1 | sysmon |
| DC0039 File Creation | Sysmon 11 | sysmon |
| DC0063 Windows Registry Key Modification | Sysmon 13, 14 | sysmon |
| DC0013 User Account Metadata | Security 4673 | **missing** |

One missing component makes the strict count call LSASS dumping unobservable, although 17 rules match Sysmon event 10. The one Windows analytic for [T1003.001](https://attack.mitre.org/techniques/T1003/001/) maps to these five components. List any technique's components with `jq`.

```bash
jq -r --arg t T1003.001 '(.objects | map({key: .id, value: .}) | from_entries) as $by
  | .objects[] | select(.type == "relationship" and .relationship_type == "detects")
  | select($by[.target_ref].external_references[0].external_id == $t)
  | $by[.source_ref].x_mitre_analytic_refs[]? | $by[.] | .x_mitre_log_source_references[]
  | "\($by[.x_mitre_data_component_ref].external_references[0].external_id)  \(.name)  \(.channel)"' enterprise-attack.json
```

### Scoping the matrix by estate

| Segment | ATT&CK platforms (techniques) | Log sources |
| --- | --- | --- |
| Laptops | Windows (479), macOS (357), Office Suite (79) | Endpoint agent, Sysmon, Microsoft 365 audit |
| Servers | Linux (356), Windows, ESXi (117) | auditd, endpoint agent, vCenter events |
| Cloud | IaaS (104), SaaS (78), Identity Provider (49) | CloudTrail, Backstage, Entra ID |
| Clusters | Containers (48) | Kubernetes audit, runtime sensor |
| Network | Network Devices (100) | Firewall and router syslog |

Measured against all 706 techniques, an estate without ESXi or an office suite can't reach full coverage. ATT&CK also maps T1059.005 Visual Basic to Linux. That entry lowers the score of an Ubuntu database server with no office suite. The counts above come from this command.

```bash
jq -r '.objects[] | select(.type == "attack-pattern" and (.revoked | not) and (.x_mitre_deprecated | not))
  | .x_mitre_platforms[]' enterprise-attack.json | sort | uniq -c | sort -rn
```

A model drafts a reason per technique a segment can't host, a reviewer accepts or rejects it, and the accepted IDs leave that segment's count.

```yaml [examples/coverage/not-applicable.yml]
linux_servers:
  - id: T1059.005   # Visual Basic
    model: "No office suite, so no VBA macros"
    review: accepted
  - id: T1204.002   # Malicious File
    model: "No desktop, so no user opens attachments"
    review: rejected, admins download and run scripts over SSH
```

## References

- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [MITRE ATT&CK Containers matrix](https://attack.mitre.org/matrices/enterprise/containers/)
- [MITRE ATT&CK data components](https://attack.mitre.org/datacomponents/)
- [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/)
- [mitre/cti: enterprise-attack STIX bundle](https://github.com/mitre/cti/tree/master/enterprise-attack)
- [CTID: Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ATT&CK Navigator source](https://github.com/mitre-attack/attack-navigator)
- [Sigma tags appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
