---
icon: target
title: Logging and technique coverage
description: Map the logs you ingest to ATT&CK data components, then measure which techniques your Sigma rules cover.
badges: ["ATT&CK", "data components", "sigma analyze", "custom log sources"]
---

Someone will ask what percentage of ATT&CK you cover, and the honest answer depends on two separate questions. Which techniques could your logs show at all, and which of those have a rule that would fire? This page answers both with files you can run, starting from a Sigma log source for an in-house application. From there it maps each log source to ATT&CK data components and joins that map with the tags on your rules.

> [!TIP] Do this
> 1. Give every in-house log a Sigma `logsource` and a [pipeline](/docs/pipelines) that points it at its index or table.
> 2. Write down which ATT&CK data components each log source provides, in a file next to your rules.
> 3. Count techniques your logs can observe before you count techniques your rules cover, and report both.
> 4. Count each estate segment against its own scoped matrix, minus the techniques that can't occur there.
> 5. Treat a technique with one rule as a gap with a name on it, and score that rule with the [robustness levels](/docs/method#scoring-rules).

> [!WARNING] Keep coverage charts away from auditors
> Don't show an ATT&CK coverage dashboard to an auditor. They'll treat 100% as the goal, and a mapping percentage gives the board a false sense of security. ATT&CK exists to show defenders which parts of their business are unmapped, so report which parts are still unmapped and leave the percentage out.

## Log sources in Sigma's taxonomy

A Sigma rule names its log source with up to three values. `product` is the system that writes the log, such as `windows` or `aws`. `service` narrows it to one log of that product, such as `security` or `cloudtrail`, and `category` groups events of one kind across products, such as `process_creation`, which Sysmon event 1 and Security event 4688 both provide. The [taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md) lists the values SigmaHQ uses, and the [log sources](/docs/sources) page covers how the Windows and cloud logs get to your SIEM.

None of these values point at an index or a table. The backend learns that from a pipeline, which is why the same rule can run against `index=sysmon` in Splunk and `logs-windows.sysmon_operational-*` in Elasticsearch. That indirection also means you can invent your own values for logs SigmaHQ doesn't know about, and nothing in the converter will object.

## Defining an in-house log source

Most organisations have at least one application an attacker wants more than any Windows host, the admin portal that creates customer accounts, issues API tokens and changes billing. Contoso calls theirs Backstage, and it writes one JSON record per admin action. SigmaHQ won't ship rules for it, so the detection team owns the log source, the field names and the rules.

You're better off with `product` for the organisation and `service` for the application, so every in-house log shares `product: contoso` and your pipeline can match them together. You'll want the log's own field names in the rule, flattened, as Sigma has no taxonomy to translate from, and a `definition` that tells the next engineer which log this is. The spec says values are lower case with underscores, so `backstage_audit` rather than `Backstage-Audit`.

The rule below catches an administrator creating an admin-scoped API token for somebody else, which is a quiet way to keep access after a password reset ([T1098](https://attack.mitre.org/techniques/T1098/)). The `fieldref` modifier compares two fields of the same event, so a token an administrator creates for themselves doesn't match. Each pipeline maps the flat rule fields to where the SIEM stores them and names the index or the table.

```sigma live targets="splunk,sqlite" focus="10-21"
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
  {"_expect": true, "_note": "alice gives bob an admin token at 02:13 from an unfamiliar address", "timestamp": "2026-12-14T02:13:07Z", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "bob@contoso.com", "scopes": "admin:write", "result": "success", "src_ip": "203.0.113.24"},
  {"_expect": true, "_note": "A helpdesk account issues an admin token for the billing service account", "timestamp": "2026-12-15T09:41:55Z", "action": "api_token.create", "actor": "helpdesk-07@contoso.com", "target_user": "svc-billing@contoso.com", "scopes": "admin:read billing:write", "result": "success", "src_ip": "198.51.100.12"},
  {"_expect": false, "_note": "alice creates an admin token for herself", "timestamp": "2026-12-15T10:02:11Z", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "alice@contoso.com", "scopes": "admin:write", "result": "success", "src_ip": "198.51.100.12"},
  {"_expect": false, "_note": "carol gets a read-only reporting token", "timestamp": "2026-12-16T14:20:00Z", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "carol@contoso.com", "scopes": "reports:read", "result": "success", "src_ip": "198.51.100.12"},
  {"_expect": false, "_note": "The portal refuses dave's admin token because MFA timed out", "timestamp": "2026-12-16T23:58:40Z", "action": "api_token.create", "actor": "dave@contoso.com", "target_user": "erin@contoso.com", "scopes": "admin:write", "result": "denied", "src_ip": "203.0.113.24"}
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
```yaml pipeline target="sqlite" focus="7-9,16-17"
name: Backstage audit log in SQLite
priority: 100
transformations:
  - id: backstage_fields
    type: field_name_mapping
    mapping:
      actor: actor_email
      target_user: target_email
      src_ip: client_ip
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
  - id: backstage_table
    type: set_state
    key: table
    val: backstage_audit
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
```

Splunk gets the index and sourcetype as search terms and the field comparison as a `where` clause. The [SQLite backend](/docs/sqlite) reads its table name from pipeline state, so `set_state` replaces the default `logs` table with `backstage_audit`. Both comparisons are case-sensitive, which is fine here because Backstage writes email addresses in lower case. You should check that assumption against your own log before you copy the rule, for example by pasting a few exported Backstage events into the [Studio](/) next to the rule.

> [!TASK] Before reading on
> Change `scopes|contains` to plain `scopes` in the rule above and watch the events bar. Try to say which events stop matching before you look, and why a scope list stored as one string needs `contains`.

### Hunting the table first

Before a rule like this goes live, load a week of the audit log into SQLite and look at it, because a new log source usually holds surprises. Hunting a table you just built is cheap, and it tells you whether the field values in your rule exist at all. This hand-written query stacks tokens created for other people by actor and source address, run against the five test events above:

```sql
SELECT actor_email, client_ip, COUNT(*) AS tokens,
       COUNT(DISTINCT target_email) AS targets, MIN(timestamp) AS first_seen
FROM backstage_audit
WHERE action = 'api_token.create' AND target_email <> actor_email
GROUP BY actor_email, client_ip
ORDER BY tokens DESC;
```

| actor_email | client_ip | tokens | targets | first_seen |
| --- | --- | --- | --- | --- |
| alice@contoso.com | 198.51.100.12 | 1 | 1 | 2026-12-16T14:20:00Z |
| alice@contoso.com | 203.0.113.24 | 1 | 1 | 2026-12-14T02:13:07Z |
| dave@contoso.com | 203.0.113.24 | 1 | 1 | 2026-12-16T23:58:40Z |
| helpdesk-07@contoso.com | 198.51.100.12 | 1 | 1 | 2026-12-15T09:41:55Z |

Two different accounts used `203.0.113.24`, one of them at two in the morning and the other with a denied attempt. The rule skips denied attempts on purpose, so this pairing only shows up when you hunt, and it's a good argument for a second, lower-severity rule on `result: denied` grouped by address. The [SQLite guide](/docs/sqlite#building-the-case-database) shows how to load a JSON export into a table like this one.

## Mapping log sources to data components

ATT&CK describes what a defender has to collect through data components, such as [DC0032 Process Creation](https://attack.mitre.org/datacomponents/DC0032/) or [DC0010 User Account Modification](https://attack.mitre.org/datacomponents/DC0010/). Since ATT&CK v18 each technique has a detection strategy, each strategy holds analytics for one or more platforms, and each analytic lists the data components it reads. That chain is what lets you ask which techniques your logs could show, before anyone writes a rule.

<Flow title="Backstage audit log to a Sigma rule" :steps="[
  { label: 'Backstage audit log', sub: 'contoso / backstage_audit', group: 'Your estate' },
  { label: 'Data components', sub: 'DC0006, DC0010, DC0038, DC0067', via: 'mapped by hand', group: 'Your estate' },
  { label: 'Techniques', via: 'ATT&CK analytics', branches: [
    { label: 'T1098 Account Manipulation', sub: 'SaaS analytic reads DC0010' },
    { label: 'T1621 MFA Request Generation', sub: 'SaaS analytic reads DC0038' },
    { label: 'T1213.005 Messaging Applications', sub: 'needs DC0038 and DC0067' },
  ] },
  { label: 'Sigma rule', sub: 'tags attack.t1098', via: 'tags', accent: true },
]" />

The mapping from your log sources to data components is a human judgement, and it belongs in a YAML file in the rule repository so it gets reviewed like code. Each entry also carries the Sigma log source it corresponds to and the ATT&CK platforms it covers, because an analytic for Windows says nothing about CloudTrail.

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

Be stingy with [DC0038 Application Log Content](https://attack.mitre.org/datacomponents/DC0038/). It's the catch-all component, and listing it for Backstage is what makes T1621 look observable, through an analytic written for Okta's `MFAChallengeIssued` event. That claim only holds if Backstage logs MFA prompts, so check each technique a custom source adds against the event names it writes.

You can start the map from published work. MITRE's Center for Threat-Informed Defense (CTID) maintains [Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack) (SMAP), which ties ATT&CK data sources to concrete logs and sensors. [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) keeps YAML files that score each data source's quality apart from your visibility and detection scores, the same split between observing and alerting this page reports. SMAP was built on ATT&CK v13 data sources, so check each entry against the current component IDs before you copy it.

## Techniques your logs can observe

The script [`examples/coverage/reach.py`](https://github.com/northsh/detection.studio/blob/main/examples/coverage/reach.py) reads ATT&CK's STIX bundle from [mitre/cti](https://github.com/mitre/cti), the source map and a folder of Sigma rules. It counts a technique as seen when an analytic for one of your platforms reads any of your data components, and again when it reads every one of them. The rules here are a slice of SigmaHQ (Windows process access, the Windows Security log, CloudTrail and Linux auditd) plus the Backstage rule.

```bash
curl -sO https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
python3 reach.py enterprise-attack.json sources.yml rules/
```

```text
Tactic                 Techniques Seen (any) Seen (all)  Rules  One rule
stealth                       151        125         52     21        14
persistence                   113         84         42     22        12
privilege-escalation           96         65         29     23        12
defense-impairment             57         36         21     11         3
credential-access              68         51         21     19         9
discovery                      49         46         19     10         8
execution                      66         48         15     13         7
command-and-control            45         43         13      4         4
collection                     41         35         13      6         6
lateral-movement               23         20         10     10         5
impact                         33         29          6      5         2
exfiltration                   20         18          6      3         1
initial-access                 22         21          5     12         5
resource-development           51          0          0      1         1
reconnaissance                 46          0          0      0         0
all techniques                706        486        196    118        67

53 of 281 rules read a log source we don't ingest:
    53  linux/auditd

Without sysmon, 160 techniques go dark: T1005 T1006 T1011.001 T1018 T1020 T1021 T1021.001 T1021.002 ...
Without windows_security, 43 techniques go dark: T1021 T1021.001 T1021.002 T1021.003 T1036 T1036.004 T1037 T1053.002 ...
Without cloudtrail, 10 techniques go dark: T1082 T1087 T1136.003 T1528 T1555.006 T1556.009 T1578.005 T1666 ...
Without backstage_audit, 9 techniques go dark: T1213.004 T1213.005 T1534 T1621 T1684.001 T1687 T1698 T1699 ...
```

The two "seen" columns bracket the truth, and the gap between 486 and 196 is wide because most ATT&CK analytics correlate several components. [T1003.001](https://attack.mitre.org/techniques/T1003/001/) is the clearest case. Its only Windows analytic wants Sysmon events 1, 10, 11 and 13 plus Security event 4673. This estate doesn't map 4673 (DC0013), so the strict count calls LSASS dumping unobservable even though 17 rules in the slice match Sysmon event 10. The strict number is the one to quote to leadership, and the optimistic one is for finding to find techniques where one extra event ID would close a gap.

The "go dark" lines are the most useful part. They say what you lose when a source stops arriving, which is a better argument for a log pipeline's budget than a heat map, and a reason to alert on [silent hosts](/docs/deeper/silent-hosts). The 53 auditd rules are the opposite problem: they are tagged, they show up on every coverage chart, and they can't fire, because this estate doesn't ship auditd.

## Scoping the matrix by estate

The 706 techniques above include Office macros, ESXi and network device firmware, whether your estate runs them or not. Split the count by estate segment and ATT&CK platform instead, and each segment gets a denominator it can reach. The Enterprise bundle tags every technique with `x_mitre_platforms`.

| Segment | ATT&CK platforms | Typical log sources |
| --- | --- | --- |
| Laptops | Windows, macOS, Office Suite | Endpoint agent, Sysmon, Microsoft 365 audit |
| Servers | Linux, Windows, ESXi | auditd, endpoint agent, vCenter events |
| Cloud | IaaS, SaaS, Identity Provider | CloudTrail, Backstage, Entra ID |
| Clusters | Containers | Kubernetes audit, runtime sensor |
| Network | Network Devices | Firewall and router syslog |

Phones and plant floors have their own matrices, [Mobile](https://github.com/mitre/cti/tree/master/mobile-attack) (Android, iOS) and [ICS](https://github.com/mitre/cti/tree/master/ics-attack), in separate bundles. Load them only for segments that run managed phones or operational technology.

Platform tags are still too coarse. ATT&CK lists T1059.005 Visual Basic under Linux, which counts against an Ubuntu database server with no office suite. Describe each segment in a file, have a model mark the techniques that can't occur there with a reason, and review its answer before anything leaves the count.

```yaml [examples/coverage/segments.yml]
linux_servers:
  platforms: [Linux]
  sources: [auditd, edr_linux]
  description: Ubuntu 24.04 web and database hosts. No desktop, no office suite, no mail client. Admins log in over SSH.
prompt: >
  For each technique in the segment's platforms, answer applies: false only when
  the description rules it out, and quote the words that do. Otherwise applies: true.
```

```yaml [examples/coverage/not-applicable.yml]
linux_servers:
  - id: T1059.005   # Visual Basic
    model: "No office suite, so no VBA macros"
    review: accepted
  - id: T1204.002   # Malicious File
    model: "No desktop, so no user opens attachments"
    review: rejected, admins download and run scripts over SSH
```

Drop the accepted IDs from that segment's denominator before you divide, and keep the rejected ones with the reviewer's reason, so the next model run doesn't relitigate them. Re-run the model when a segment's description changes, such as a new desktop image on the servers.

## Counting rules with sigma analyze

sigma-cli 4.2.0 has three analysis commands. `sigma analyze attack` writes an [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layer from the `attack.t*` tags, scored by rule count (`count`), the highest rule level (`max`) or a sum of levels (`level`). Its filters change the answer a lot on the same 281 rules.

```bash
sigma analyze attack count layer.json rules/
sigma analyze attack count --min-status test --min-level high layer_high.json rules/
```

| Rules counted | Techniques with a rule | Most rules on one technique |
| --- | --- | --- |
| Every tagged rule | 150 | 20 on T1685 |
| `test` status or better, `high` level or above | 79 | 11 on T1003.001, T1027 and T1059.001 |
| Rules on a log source we ingest (`reach.py`) | 118 | 17 on T1685 and T1003.001 |

The layer declares ATT&CK 20.1 and opens in the Navigator as a heat map, which is what most people mean by a coverage chart. It knows nothing about your logs, so the 53 auditd rules count the same as the rest. `sigma analyze logsource` prints rule counts by level per log source, but it groups by `category` alone, so every CloudTrail, Security and Backstage rule goes into one row labelled `None`. For anything past a first look, parse the rules directly, as `reach.py` does. `sigma analyze fields -t splunk -p <pipeline>` is the other useful one, because it lists the fields a set of rules needs after your pipeline, which you can diff against the SIEM's field list.

Tags only count if they are current. SigmaHQ has moved firewall and tool tampering to newer IDs such as T1685, and a rule tagged with a revoked technique drops out of a fresh layer without a warning. If you run [`sigma check`](/docs/ci) in CI, a bad tag fails the build.

If you count from a SigmaHQ clone, point `sigma analyze attack` at `rules/` and leave the other folders out. `rules-threat-hunting/` holds more than 120 rules with technique tags and `rules-placeholder/` another 25, and neither folder is meant to alert. A broad hunting query counted as coverage hides the techniques where you most need an alerting rule.

## Reading the numbers

A technique with one rule is covered in the heat map and nearly uncovered against an attacker who knows the rule. In the slice above, 67 of the 118 covered techniques rest on a single rule, and many of those rules match a tool name or a command line, which score at the bottom of the [robustness scale](/docs/method#scoring-rules). Five rules on one technique aren't five times the coverage either, because they usually read the same field from the same log and fail together when that log stops.

The numbers worth reporting are three per tactic: techniques your logs can observe, techniques with a rule that has been [tested against events](/docs/first-rule#prove-it-with-events), and techniques whose best rule scores 3 or higher. Colour the Navigator layer by the third number, and the chart stops rewarding whoever writes the most hash rules.

## References

- [Sigma specification: logsource](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#logsource)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Sigma tags appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md)
- [MITRE ATT&CK data components](https://attack.mitre.org/datacomponents/)
- [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/)
- [mitre/cti: enterprise-attack STIX bundle](https://github.com/mitre/cti/tree/master/enterprise-attack)
- [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [ATT&CK T1098: Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- [ASD's ACSC: Best practices for event logging and threat detection (2024)](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/best-practices-event-logging-threat-detection)
- [CTID: Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack)
- [DeTT&CT: data source, visibility and detection scoring](https://github.com/rabobank-cdc/DeTTECT)
