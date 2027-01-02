---
icon: onboard
title: Context and enrichment
description: Join asset, identity and indicator data to a match, choose when the join runs, and keep hosts and accounts missing from the lookup in the results.
---

Would you investigate a CloudTrail event showing a `CreateAccessKey` call by `role/orders-api`? The role belongs to a web service. CloudTrail gives you its name, but to find out who owns the role and what the service is supposed to do, you'll need to look it up in your inventory.

Adding that context to the event is called enrichment. Your scheduled rule can keep running without an error even if the lookup is out of date, incomplete or empty.

<Flow title="Context joined to one CloudTrail event" :steps="[
  { label: 'CreateAccessKey', kind: 'event', sub: 'role ARN and source address', icon: 'aws' },
  { label: 'Role inventory', kind: 'store', sub: 'owner, workload, environment', via: 'join on role ARN' },
  { label: 'Unlisted?', kind: 'decision', sub: 'kept and labelled', accent: true },
  { label: 'Alert', kind: 'service', sub: 'owner and environment filled in' },
]" />

## People and workloads in CloudTrail

Before you buy or build a lookup, check what the event already says. The rule below should catch a stolen workload role that leaves itself a long-term credential. It treats `AssumedRole` as "a machine", a common mapping in cloud log schemas. Engineers who sign in through IAM Identity Center also arrive as `AssumedRole`. Before reading on, try to exclude them without excluding the last event.

```sigma live exercise focus="7-12"
title: Workload role creates a long-term credential
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateAccessKey
      - CreateLoginProfile
    userIdentity.type: AssumedRole
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker uses the web service's stolen role to create a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/orders-api", "userName": "orders-api"}}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "An engineer signed in through IAM Identity Center rotates a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/alice@example.com", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", "userName": "AWSReservedSSO_Admin_0123456789abcdef"}}}, "sourceIPAddress": "198.51.100.20"},
  {"_expect": true, "_note": "An attacker names a new role after an Identity Center one", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_backup/session", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/AWSReservedSSO_Admin_backup", "userName": "AWSReservedSSO_Admin_backup"}}}, "sourceIPAddress": "203.0.113.45"}
]
```

> [!SUCCESS]- Show the answer
> Identity Center creates its roles under the path `aws-reserved/sso.amazonaws.com/`, which appears in `sessionIssuer.arn`. The role name starts with `AWSReservedSSO_`, but whoever creates a role chooses its name, so a filter on the name lets the third event through.
>
> Give people their own rule at a lower level, as administrators create keys for real work. Elastic's [Identity Center credential rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/persistence_identitycenter_permission_set_session_creates_persistent_iam_credential.toml) covers that half with the same path.

The Splunk tab also joins the owner and environment from a role inventory, through a [pipeline template](/docs/data-quality/field-mapping#settings-per-rule).

```sigma live focus="13-15"
title: Workload role creates a long-term credential
id: 0f4b7a92-6d3e-4c18-a5b7-92e1c0d8f364
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateAccessKey
      - CreateLoginProfile
    userIdentity.type: AssumedRole
  filter_main_people:
    userIdentity.sessionContext.sessionIssuer.arn|contains: ':role/aws-reserved/sso.amazonaws.com/'
  condition: selection and not filter_main_people
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker uses the web service's stolen role to create a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/orders-api", "userName": "orders-api"}}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "An engineer signed in through IAM Identity Center rotates a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/alice@example.com", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", "userName": "AWSReservedSSO_Admin_0123456789abcdef"}}}, "sourceIPAddress": "198.51.100.20"},
  {"_expect": true, "_note": "An attacker names a new role after an Identity Center one", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_backup/session", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/AWSReservedSSO_Admin_backup", "userName": "AWSReservedSSO_Admin_backup"}}}, "sourceIPAddress": "203.0.113.45"}
]
```
```yaml pipeline target="splunk" focus="7-10"
name: Role owner and environment
priority: 100
postprocessing:
  - id: role_context
    type: template
    template: |-
      {{ query }}
      | lookup aws_roles role_arn AS userIdentity.sessionContext.sessionIssuer.arn OUTPUT owner environment
      | eval owner=coalesce(owner, "unlisted"), environment=coalesce(environment, "unlisted")
```

## Entities missing from the lookup

Try a recent event. If you join this morning's events to last night's inventory, any role created since the export will be missing, whether your team created it or an attacker did. Check which joins keep the event when the lookup finds nothing.

| Join | Event with no match | Safer form |
| --- | --- | --- |
| Splunk `lookup` | Kept, output fields missing | `coalesce` to `unlisted` |
| ES\|QL `LOOKUP JOIN` | Kept, output fields null. A key listed twice duplicates the row | One row per key in the lookup index |
| KQL `join` | Dropped, as the default kind is `innerunique` | `lookup`, which defaults to `leftouter` |
| SQL `JOIN` | Dropped | `LEFT JOIN` |

A kept event can still fall out at the next filter. In ES|QL and SQL, `environment != "dev"` drops a null, and so does `environment!="dev"` in a Splunk search. KQL fills a string column with an empty string and keeps the row. Label the gap before you compare and all four agree.

```kql [Hand-written: Sentinel]
AWSCloudTrail
| where EventName in ("CreateAccessKey", "CreateLoginProfile")
| lookup kind=leftouter (_GetWatchlist('AwsRoles')
    | project SessionIssuerArn = tostring(SearchKey), Owner = tostring(Owner), Environment = tostring(Environment)) on SessionIssuerArn
| extend Environment = iff(isempty(Environment), "unlisted", Environment)
| where Environment != "dev"
```

<Cards>
<Card href="/docs/field-availability#engine-behaviour-by-state" title="Engine behaviour by state">How each engine treats a missing, null or empty field.</Card>
</Cards>

Keep a daily count of the entities that came back unlisted. If the count jumps from 5 to 400, check whether the last inventory export completed before you treat the increase as a change in your fleet. Until you know which records are missing, it's hard to rely on severity scores based on [asset criticality](/docs/scoring).

## Join time

If a role changes hands after an alert, an analyst may need to know who owned it at the time or who owns it today. How often that information changes and which answer you need will help you decide whether to join at ingest or at search time.

| Context | Changes | Join | Failure if joined at the other time |
| --- | --- | --- | --- |
| Host behind a DHCP or VPN address | Hourly | At ingest, or against leases by event time | A search next week names whoever holds the address then |
| Department, manager, employment status | Weekly | At search | The stored value says "active" for someone who left yesterday |
| Role or server owner | Monthly | At search | Every past event carries the old team |
| Threat intelligence match | Daily | At search, plus a retro search when an indicator arrives | An indicator published on Friday misses Tuesday's traffic |

## Indicators and their age

An address that appeared in a threat feed last month may have changed hands by the time you see it in a log. Keep the date, source and kind of infrastructure with each indicator so you can decide when to stop using it, as the [indicator of compromise (IOC) lookup](/docs/behaviour#keeping-iocs-out-of-rules) does. For STIX 2.1 indicators you can use `valid_from` and, where supplied, load `valid_until` into the expiry column.

| Indicator points at | Use of a match |
| --- | --- |
| A server only the attacker used | An alert until it expires |
| A CDN, shared host or cloud load balancer | A column on other alerts, since thousands of unrelated sites share the address |
| A Tor exit or VPN provider | Extra risk on a sign-in or an API call by a workload role |
| An internet-wide scanner | Nothing at the firewall. Look for outbound traffic to it |

## Context on the alert

Think back to the web service that created an access key. If you were investigating that alert, which of the following questions could you answer without leaving the SIEM?

| Question | Field to add | Source |
| --- | --- | --- |
| Whose role is it? | `owner`, `environment` | Role inventory, or the role's tags |
| Has it done this before? | First time this role called `CreateAccessKey` in 30 days | [Baseline search](/docs/baselining) |
| Which key now exists? | `responseElements.accessKey.accessKeyId` | The event |
| What else did the session do? | A saved search on `userIdentity.accessKeyId` | Link in the alert |

Let closed alerts guide the next change. If you have to leave the SIEM to find out who owns a role or look up the change ticket that explains why someone created a key, record what you needed when you close the alert. Count those notes by rule each month and add the most frequent answer to the alert. Anton Chuvakin writes that missing context [makes triage harder](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f) and adds to the load on people. The count shows how often.

## Checking the lookup

An export that writes an empty file leaves the query valid, and each entity becomes `unlisted`. Schedule a check on the row count and the age of the newest row, next to the other [health checks](/docs/health).

```spl [Hand-written: Splunk]
| inputlookup aws_roles
| stats count AS rows max(updated_epoch) AS newest
| eval age_hours=round((now() - newest) / 3600, 1)
| where rows < 200 OR isnull(newest) OR age_hours > 26
```

Set the 200 a little below your own role count. Anyone who can edit the lookup can mark a role as `dev` and silence a rule, so give the file the same review as a [filter](/docs/filtering).

## References

- [Anton Chuvakin: Why is Threat Detection Hard? (2020)](https://medium.com/anton-on-security/why-is-threat-detection-hard-42aa479a197f)
- [AWS: CloudTrail userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- [Elastic: ES|QL LOOKUP JOIN](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join)
- [Microsoft: lookup operator](https://learn.microsoft.com/en-us/kusto/query/lookup-operator)
- [OASIS: STIX 2.1 specification](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [Ved K: The Cloud-Native Detection Engineering Handbook](https://cloudnativedetection.substack.com/p/the-cloud-native-detection-engineering)
