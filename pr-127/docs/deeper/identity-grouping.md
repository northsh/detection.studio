# Group by identity

> Count cloud API enumeration per credential, as attackers can rotate source addresses on every call.

Source: https://detection.studio/docs/deeper/identity-grouping

> [!TIP] Page summary
> - Count discovery calls (`List*`, `Describe*`, `GetCallerIdentity`) and access-denied errors.
> - Group by `userIdentity.arn`, the principal that signed the request.
> - Alert on 10 or more distinct `eventName` values in 5 minutes, with `value_count`.
> - Exclude known automation roles by role ARN and source range together, in a [filter file](https://detection.studio/docs/filtering).
> - Keep IP grouping for pre-authentication attacks such as [password spraying](https://detection.studio/docs/deeper/spraying), where the attempt has no identity yet.

A dozen API calls can look like a dozen unrelated requests if you count them by source address. Cloudflare Workers and residential proxies can give each request a different address. Check the identity behind the calls. CloudTrail records it in `userIdentity`, so a threshold on the principal still works as the addresses change.

On the [Pyramid of Pain](https://detection.studio/docs/behaviour) the credential sits at the level of tools and behaviour instead of IP addresses.

> [!FIELD] Sysdig, 2026
> An LLM agent spread 12 `GetSecretValue` calls across 11 IP addresses in 22 seconds, with Cloudflare Workers as a rotating egress pool. Sysdig's [AI agent at the wheel](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots) report describes the May 2026 intrusion, where the agent ran the post-exploitation steps. A rule that counts per source address sees one or two calls each and stays quiet. All 12 share one `eventName`, so the distinct-name count on this page misses that burst too. Cover it with a second correlation, an `event_count` of `GetSecretValue` per `userIdentity.arn`.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [CloudTrail management events](https://detection.studio/docs/sources/aws#cloudtrail-event-triggers) | An identity or AWS service calls a supported API, or someone signs in to the AWS console, whether or not it succeeds | [A multi-region trail](https://detection.studio/docs/sources/aws#collecting-the-aws-logs) |

## Common rule failures

Replay the calls from one leaked key and watch the groups the correlation creates. The base rule matches discovery calls and denied calls. As in many brute-force rules, the correlation groups by `sourceIPAddress` and counts distinct API names within each group. Watch the addresses change.

```sigma live exercise focus="29-30"
title: AWS discovery or denied call
id: 6f1c2a4e-8b3d-4c7a-9e51-2d4b7a8c0f13
name: aws_discovery_or_denied
logsource:
  product: aws
  service: cloudtrail
detection:
  discovery:
    eventName|startswith:
      - 'List'
      - 'Describe'
  whoami:
    eventName: 'GetCallerIdentity'
  denied:
    errorCode:
      - 'AccessDenied'
      - 'AccessDeniedException'
      - 'Client.UnauthorizedOperation'
  filter_main_service:
    userIdentity.type: 'AWSService'
  condition: (discovery or whoami or denied) and not filter_main_service
level: informational
---
title: AWS enumeration from one source
correlation:
  type: value_count
  rules:
    - aws_discovery_or_denied
  group-by:
    - sourceIPAddress
  timespan: 5m
  condition:
    field: eventName
    gte: 10
level: high
```
```json events
[
  {"_expect": true, "_note": "whoami", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.21"},
  {"_expect": true, "_note": "list buckets", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.37"},
  {"_expect": true, "_note": "describe instances", "eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "198.51.100.4"},
  {"_expect": true, "_note": "denied write", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "198.51.100.77"},
  {"_expect": false, "_note": "AWS service", "eventSource": "kms.amazonaws.com", "eventName": "ListAliases", "userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}, "sourceIPAddress": "cloudtrail.amazonaws.com"},
  {"_expect": false, "_note": "ordinary write", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "192.0.2.44"}
]
```
```json replay
[
  {"note": "One key makes twelve different calls from twelve addresses in 22 seconds", "alert": true, "every": "2s", "events": [
    {"eventName": "GetCallerIdentity", "sourceIPAddress": "203.0.113.21", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListBuckets", "sourceIPAddress": "203.0.113.22", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeInstances", "sourceIPAddress": "203.0.113.23", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListUsers", "sourceIPAddress": "203.0.113.24", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListRoles", "sourceIPAddress": "203.0.113.25", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListFunctions", "sourceIPAddress": "203.0.113.26", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeDBInstances", "sourceIPAddress": "203.0.113.27", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListSecrets", "sourceIPAddress": "203.0.113.28", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeVpcs", "sourceIPAddress": "203.0.113.29", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListKeys", "sourceIPAddress": "203.0.113.30", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListClusters", "sourceIPAddress": "203.0.113.31", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeSnapshots", "sourceIPAddress": "203.0.113.32", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]},
  {"note": "A deploy job lists the same bucket forty times", "alert": false, "every": "2s", "events": [
    {"_times": 40, "eventName": "ListObjects", "sourceIPAddress": "192.0.2.44", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]}
]
```

The base rule matches the four enumeration calls as it should, but the correlation misses the replayed run. It keeps one group per `sourceIPAddress`, so twelve calls from twelve addresses make twelve groups of one.

Before reading on, try to change one line so the twelve calls fall in one group. Pick a field the attacker cannot change between requests.

## How to fix it

> [!SUCCESS]- Show the answer
> Group by `userIdentity.arn`. Every call made with the leaked key carries `arn:aws:iam::111122223333:user/ci-deploy`, whichever Worker sent it, so the twelve calls in the replay form one group with twelve distinct names. The base rule and its `id` stay the same, so the filter file below still attaches to it.

```sigma live focus="29-30"
title: AWS discovery or denied call
id: 6f1c2a4e-8b3d-4c7a-9e51-2d4b7a8c0f13
name: aws_discovery_or_denied
logsource:
  product: aws
  service: cloudtrail
detection:
  discovery:
    eventName|startswith:
      - 'List'
      - 'Describe'
  whoami:
    eventName: 'GetCallerIdentity'
  denied:
    errorCode:
      - 'AccessDenied'
      - 'AccessDeniedException'
      - 'Client.UnauthorizedOperation'
  filter_main_service:
    userIdentity.type: 'AWSService'
  condition: (discovery or whoami or denied) and not filter_main_service
level: informational
---
title: AWS enumeration by one identity
correlation:
  type: value_count
  rules:
    - aws_discovery_or_denied
  group-by:
    - userIdentity.arn
  timespan: 5m
  condition:
    field: eventName
    gte: 10
level: high
```
```json events
[
  {"_expect": true, "_note": "whoami", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.21"},
  {"_expect": true, "_note": "list buckets", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.37"},
  {"_expect": true, "_note": "denied write", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "198.51.100.77"},
  {"_expect": false, "_note": "audit role", "eventSource": "iam.amazonaws.com", "eventName": "ListUsers", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}, "sourceIPAddress": "192.0.2.15"},
  {"_expect": true, "_note": "stolen audit session", "eventSource": "iam.amazonaws.com", "eventName": "ListUsers", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}, "sourceIPAddress": "203.0.113.90"},
  {"_expect": false, "_note": "AWS service", "eventSource": "kms.amazonaws.com", "eventName": "ListAliases", "userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}, "sourceIPAddress": "cloudtrail.amazonaws.com"}
]
```
```yaml filter focus="8-11"
title: Scheduled security audit role
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - 6f1c2a4e-8b3d-4c7a-9e51-2d4b7a8c0f13 # AWS discovery or denied call
  selection:
    userIdentity.sessionContext.sessionIssuer.arn: 'arn:aws:iam::111122223333:role/SecurityAudit'
    sourceIPAddress|cidr: '192.0.2.0/24'
  condition: not selection
```
```json replay
[
  {"note": "One key makes twelve different calls from twelve addresses in 22 seconds", "alert": true, "every": "2s", "events": [
    {"eventName": "GetCallerIdentity", "sourceIPAddress": "203.0.113.21", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListBuckets", "sourceIPAddress": "203.0.113.22", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeInstances", "sourceIPAddress": "203.0.113.23", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListUsers", "sourceIPAddress": "203.0.113.24", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListRoles", "sourceIPAddress": "203.0.113.25", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListFunctions", "sourceIPAddress": "203.0.113.26", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeDBInstances", "sourceIPAddress": "203.0.113.27", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListSecrets", "sourceIPAddress": "203.0.113.28", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeVpcs", "sourceIPAddress": "203.0.113.29", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListKeys", "sourceIPAddress": "203.0.113.30", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListClusters", "sourceIPAddress": "203.0.113.31", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeSnapshots", "sourceIPAddress": "203.0.113.32", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]},
  {"note": "A deploy job lists the same bucket forty times", "alert": false, "every": "2s", "events": [
    {"_times": 40, "eventName": "ListObjects", "sourceIPAddress": "192.0.2.44", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]},
  {"note": "The audit role enumerates from its own network", "alert": false, "every": "2s", "events": [
    {"eventName": "GetCallerIdentity", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListBuckets", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeInstances", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListUsers", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListRoles", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListFunctions", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeDBInstances", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListSecrets", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeVpcs", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListKeys", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListClusters", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeSnapshots", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}}
  ]}
]
```

Your posture scanner, CSPM and inventory tools enumerate every account on a schedule, and they would fire this rule every run. The filter drops them, but only when the role and the source range match together. The fifth event uses the same audit session from an address outside your NAT range, as a stolen session token would, and it still counts. If you exclude on the role alone, you hand the attacker an identity that your rule ignores.

> [!TIP] Assumed roles
> An attacker who re-assumes a role for each request splits the count again. For an assumed role, `userIdentity.arn` ends in the session name, which the caller chooses on every `AssumeRole`. Add a second correlation grouped by `userIdentity.sessionContext.sessionIssuer.arn`, the role itself, with a higher threshold. `userIdentity.accessKeyId` also changes with each temporary session, so keep it for triage and out of `group-by`.

The Splunk output runs unchanged, as Splunk's AWS add-on keeps CloudTrail's field names. [Cloud logs per SIEM](https://detection.studio/docs/data-quality/field-mapping#cloud-logs-per-siem) maps them to Elastic's ECS and Sentinel's `AWSCloudTrail` columns.

## IP grouping that still works

Group by the field that costs the attacker most to change. Before authentication there is no trusted identity, only a claimed user name, so the source is the only stable key and per-IP counting is right. After authentication the credential is the stable key and the address is free.

| Stage | Stable key | Example |
| --- | --- | --- |
| Before sign-in | Source address or network | [Password spraying](https://detection.studio/docs/deeper/spraying), with a tenant-wide rule for rotating sprays |
| After sign-in, cloud API | `userIdentity.arn`, role ARN | This page |
| After sign-in, console session | User and session | Impossible travel, new ASN for a user |

Source addresses still work as a second signal after sign-in, since a known identity calling from 11 addresses in a minute is itself unusual. A `value_count` of distinct `sourceIPAddress` per `userIdentity.arn` catches the rotation directly. Run it next to the enumeration rule, as a careful operator can enumerate from one address.

> [!FIELD] Elastic Security Labs, 2026
> Count per identity, and when one fires, pull the other calls made by that identity and from its source address before you triage the alert. Elastic's [CyberStrikeAI write-up](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) reconstructs a 16-day intrusion across four AWS accounts and eight identities from CloudTrail. Six detection rules each caught only part of it, and the shared source address tied the eight identities together.

## Which threshold

Ten distinct API names in five minutes is a starting point, as engineers clicking through the console produce bursts of `Describe*` calls. Run the correlation for a week as a hunt and set your threshold above the busiest human identity. Agents move faster than people, so give them a second rule with a shorter window and a lower threshold. Fixed time buckets can split a burst in two, as the [spraying page](https://detection.studio/docs/deeper/spraying#choosing-group-by-and-timespan) explains.

## Hunting tips

Read the alert's access key prefix first. AWS documents `AKIA` as the prefix of a long-term access key and `ASIA` as the prefix of a temporary STS key, as listed in [IAM unique ID prefixes](https://github.com/awsdocs/iam-user-guide/blob/main/doc_source/reference_identifiers.md). An `AKIA` key enumerating from rotating addresses is a leaked static secret you can disable now. An `ASIA` key belongs to a temporary session, most often a role's, so also find what handed it out and revoke the role's active sessions.

Attackers without agent tooling spread one key across addresses too. In Datadog's [attacker doth persist too much](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/) case, a leaked `AKIA` key in an organization management account was used from five distinct IP addresses within 150 minutes, and the attacker then built persistence in Identity Center and Lambda. A per-identity count of distinct `sourceIPAddress` values over that window groups those five addresses under one ARN, where a per-IP count splits them into five sources.

Anonymous S3 reads carry no ARN to group on. Each session in Datadog's [ARTEX sightings](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) opened with unauthenticated `GetObject` and `ListObjects` calls, which CloudTrail records with a `userIdentity.type` of `AWSAccount` and an `accountId` of `anonymous`. Group those by bucket and source address, and turn on S3 data events for the buckets, or CloudTrail won't record them.

## Testing the rule

Run the ten read-only calls below within five minutes, from a role that isn't in your filter file. Each has a different `eventName`.

```bash
aws sts get-caller-identity
aws iam list-users
aws iam list-roles
aws iam list-policies
aws s3api list-buckets
aws lambda list-functions
aws ec2 describe-instances
aws ec2 describe-vpcs
aws ec2 describe-subnets
aws ec2 describe-security-groups
```

Turn on a VPN halfway through, and the count per identity should still reach ten while the count per address stops at five. The broken rule relied on that second count. Denied calls count too.

## Sigma rules on GitHub

The public rules below match single events. None of them counts enumeration per identity, so feed them into the correlation or run them beside it.

| Rule | Repository | Covers |
| --- | --- | --- |
| [Potential Bucket Enumeration on AWS](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_enum_buckets.yml) | SigmaHQ/sigma | `ListBuckets` from anything but an assumed role, so it skips stolen role sessions |
| [Malicious Usage Of IMDS Credentials Outside Of AWS Infrastructure](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_imds_malicious_usage.yml) | SigmaHQ/sigma | Instance role credentials (`assumed-role/aws:`) used for calls AWS doesn't log as internal |
| [AWS STS GetSessionToken Misuse](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_sts_getsessiontoken_misuse.yml) | SigmaHQ/sigma | An IAM user minting temporary credentials, which splits later calls across new `ASIA` keys |
| [AWS STS GetCallerIdentity Enumeration Via TruffleHog](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_sts_getcalleridentity_trufflehog.yml) | SigmaHQ/sigma | The key validity check secret scanners run first, by user agent, experimental |
| [PUA - AWS TruffleHog Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_pua_trufflehog.yml) | SigmaHQ/sigma | Any CloudTrail call with the `TruffleHog` user agent, experimental |

## References

- [Sysdig: AI agent at the wheel](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots)
- [Elastic Security Labs: CyberStrikeAI AWS CloudTrail intrusion](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion)
- [AWS: CloudTrail userIdentity element](https://github.com/awsdocs/aws-cloudtrail-user-guide/blob/master/doc_source/cloudtrail-event-reference-user-identity.md)
- [SigmaHQ: Potential Bucket Enumeration on AWS](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_enum_buckets.yml)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Datadog Security Labs: The attacker doth persist too much, methinks](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/)
- [AWS: IAM unique ID prefixes](https://github.com/awsdocs/iam-user-guide/blob/main/doc_source/reference_identifiers.md)
- [Datadog Security Labs: On the hunt for ARTEX, understanding agentic attacks in AWS environments](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/)
