var e=`---
icon: onboard
title: Collect on purpose
description: Map each ATT&CK technique to the log source that records it, then count the techniques your logs can observe.
badges: ["ATT&CK", "data components", "custom log sources"]
---

A rule's ATT&CK tag says nothing about whether its log arrives. In the rule set on this page, 53 of 281 rules read auditd, which the estate doesn't ship. List the techniques your logs can observe here, then count what your rules catch with [Test and measure rules](/docs/principles/testing).

> [!TIP] Do this
> 1. Give every in-house log a Sigma \`logsource\` and a [pipeline](/docs/pipelines) that points it at its index or table.
> 2. Map each log source to ATT&CK data components in a \`sources.yml\` next to your rules.
> 3. Count the techniques those components can observe, per estate segment.

## Log sources in Sigma's taxonomy

A Sigma \`logsource\` has up to three values. \`product\` names the system (\`windows\`, \`aws\`), \`service\` one log of it (\`security\`, \`cloudtrail\`), and \`category\` one kind of event across products, so \`process_creation\` covers Sysmon event 1 and Security event 4688. None of them names an index or a table, which a pipeline adds, so you can invent values for logs the [taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md) doesn't list. [Log sources](/docs/sources) covers collection.

## Defining an in-house log source

Contoso's admin portal, Backstage, issues API tokens and writes one JSON record per admin action. Use \`product\` for the organisation and \`service\` for the application, lower case with underscores as the spec asks, so one pipeline condition can match every in-house log. Keep the log's own field names, flattened, and add a \`definition\` that says which log this is.

The rule catches an administrator creating an admin-scoped token for someone else ([T1098](https://attack.mitre.org/techniques/T1098/)). \`fieldref\` compares two fields of one event, so a token for yourself doesn't match.

\`\`\`sigma live targets="splunk" focus="10-21"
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
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "alice gives bob an admin token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "bob@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": true, "_note": "Helpdesk issues an admin token for a service account", "action": "api_token.create", "actor": "helpdesk-07@contoso.com", "target_user": "svc-billing@contoso.com", "scopes": "admin:read billing:write", "result": "success"},
  {"_expect": false, "_note": "alice creates an admin token for herself", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "alice@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": false, "_note": "carol gets a read-only reporting token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "carol@contoso.com", "scopes": "reports:read", "result": "success"},
  {"_expect": false, "_note": "The portal refuses the token", "action": "api_token.create", "actor": "dave@contoso.com", "target_user": "erin@contoso.com", "scopes": "admin:write", "result": "denied"}
]
\`\`\`
\`\`\`yaml pipeline target="splunk" focus="7-9,17-18"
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
\`\`\`

Splunk's \`where\` comparison is case-sensitive, which holds only while Backstage writes email addresses in lower case. Before the rule goes live, load a week of the log into SQLite and [hunt it](/docs/sqlite#building-the-case-database) to confirm the values in the rule exist.

> [!TASK] Before reading on
> Change \`scopes|contains\` to plain \`scopes\` in the rule above and watch the events bar. Try to say which events stop matching before you look, and why a scope list stored as one string needs \`contains\`.

## Mapping log sources to data components

Since ATT&CK v18 each technique's detection strategy lists analytics, and each analytic lists the data components it reads, such as [DC0032 Process Creation](https://attack.mitre.org/datacomponents/DC0032/). Map your log sources to components once and ATT&CK tells you which techniques each can observe.

Review the map like code. Each entry carries its ATT&CK platforms, because a Windows analytic says nothing about CloudTrail.

\`\`\`yaml [examples/coverage/sources.yml]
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
\`\`\`

Be stingy with [DC0038 Application Log Content](https://attack.mitre.org/datacomponents/DC0038/). Listing it for Backstage makes T1621 observable through an analytic written for Okta's \`MFAChallengeIssued\` event, which holds only if Backstage logs MFA prompts. The Center for Threat-Informed Defense (CTID) [Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack) gives a starting map, but it uses ATT&CK v13 data sources, so check each component ID.

## Techniques your logs can observe

[\`examples/coverage/reach.py\`](https://github.com/northsh/detection.studio/blob/main/examples/coverage/reach.py) reads ATT&CK's STIX bundle from [mitre/cti](https://github.com/mitre/cti), \`sources.yml\` and a folder of Sigma rules. A technique is "seen (any)" when an analytic for one of your platforms reads any mapped component, and "seen (all)" when it reads every one. The rules are a SigmaHQ slice plus the Backstage rule.

\`\`\`bash
curl -sO https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
python3 reach.py enterprise-attack.json sources.yml rules/
\`\`\`

\`\`\`text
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
\`\`\`

Most ATT&CK analytics correlate several components, hence the gap between 486 and 196. The only Windows analytic for [T1003.001](https://attack.mitre.org/techniques/T1003/001/) wants Sysmon events 1, 10, 11 and 13 plus Security event 4673 (DC0013). This estate doesn't map 4673, so the strict count calls LSASS dumping unobservable although 17 rules match Sysmon event 10. Use the strict number as the denominator for proven coverage, and the loose one to find gaps that one more event ID closes.

The "go dark" lines price a source outage, a better argument for a log pipeline's budget than a heat map. The 53 auditd rules appear on every coverage chart and can't fire. [Source health](/docs/principles/source-health) checks that each source in \`sources.yml\` arrives with the fields your rules read.

## Scoping the matrix by estate

The 706 techniques include Office macros, ESXi and router firmware whether you run them or not. Split the count by estate segment with each technique's \`x_mitre_platforms\`, so each segment gets a denominator it can reach.

| Segment | ATT&CK platforms | Typical log sources |
| --- | --- | --- |
| Laptops | Windows, macOS, Office Suite | Endpoint agent, Sysmon, Microsoft 365 audit |
| Servers | Linux, Windows, ESXi | auditd, endpoint agent, vCenter events |
| Cloud | IaaS, SaaS, Identity Provider | CloudTrail, Backstage, Entra ID |
| Clusters | Containers | Kubernetes audit, runtime sensor |
| Network | Network Devices | Firewall and router syslog |

Platform tags are still coarse. ATT&CK lists T1059.005 Visual Basic under Linux, which counts against an Ubuntu database server with no office suite. Describe each segment in a sentence ("No desktop, no office suite, admins log in over SSH"), have a model mark the techniques that can't occur there with a quoted reason, and review every answer.

\`\`\`yaml [examples/coverage/not-applicable.yml]
linux_servers:
  - id: T1059.005   # Visual Basic
    model: "No office suite, so no VBA macros"
    review: accepted
  - id: T1204.002   # Malicious File
    model: "No desktop, so no user opens attachments"
    review: rejected, admins download and run scripts over SSH
\`\`\`

Drop the accepted IDs from that segment's denominator. Keep the rejected ones with the reviewer's reason so the next run doesn't relitigate them.

## References

- [Sigma specification: logsource](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#logsource)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [MITRE ATT&CK data components](https://attack.mitre.org/datacomponents/)
- [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/)
- [mitre/cti: enterprise-attack STIX bundle](https://github.com/mitre/cti/tree/master/enterprise-attack)
- [CTID: Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack)
`;export{e as default};
//# sourceMappingURL=collection-B84IPmIM.js.map