---
icon: hunt
title: Group by identity
description: Count cloud API enumeration per credential, as attackers can rotate source addresses on every call.
badges: ["value_count", "group-by", "aws / cloudtrail", "filter"]
---

> [!TIP] Do this
> 1. Count discovery calls (`List*`, `Describe*`, `GetCallerIdentity`) and access-denied errors.
> 2. Group by `userIdentity.arn`, the credential that signed the request.
> 3. Alert on 10 or more distinct `eventName` values in 5 minutes, with `value_count`.
> 4. Exclude known automation roles by role ARN and source range together, in a [filter file](/docs/pipelines/filters).
> 5. Keep IP grouping for pre-authentication attacks such as [password spraying](/docs/deeper/spraying), where the attempt has no identity yet.

An attacker holding a stolen access key can send every API call from a different address. Cloudflare Workers, Lambda URLs and residential proxies all give one per request. The key cannot rotate the same way: each call must be signed by it, and CloudTrail records it in `userIdentity`. A threshold keyed on the credential survives the rotation, and on the [Pyramid of Pain](/docs/principles/behaviour) it sits at the level of tools and behaviour instead of IP addresses.

> [!FIELD] Sysdig, 2026
> Sysdig's [AI agent at the wheel](https://sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots) report describes an intrusion in May 2026 where an LLM agent ran the post-exploitation steps. It used Cloudflare Workers as a rotating egress pool and spread 12 cloud API calls across 11 IP addresses in 22 seconds. A rule that counts per source address sees one or two calls each and stays quiet.

## Common rule failures

The rule below is the shape you'd probably start with, because it mirrors the brute-force rules you already run. The base rule matches discovery calls and denied calls, and the correlation counts distinct API names per `sourceIPAddress`. The test events replay a short enumeration by one leaked key from rotating egress addresses.

```sigma live targets="splunk,esql" focus="29-30"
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

The test events check the base rule, and it matches the four enumeration calls as it should. The correlation is the problem, and the test events cannot show it, because the evaluator checks single events and leaves the threshold to the converted query. Read the `stats` line of the Splunk output: one group per `sourceIPAddress`, so four calls from four addresses make four groups of one.

Before reading on, try to change one line so that the four calls land in one group. Then decide which field in the events the attacker cannot change between requests.

## How to fix it

The fix groups by `userIdentity.arn`. Every call signed by the leaked key carries `arn:aws:iam::111122223333:user/ci-deploy`, whichever Worker sent it, so the 12 calls from the Sysdig case form one group with up to 12 distinct names. The base rule and its `id` stay the same, so the filter file below still attaches to it.

```sigma live targets="splunk,esql" focus="29-30"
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

Your posture scanner, CSPM and inventory tools enumerate every account on a schedule, and they would fire this rule every run. The filter drops them, but only when the role and the source range match together. The fifth event uses the same audit session from an address outside your NAT range, which is what a stolen session token looks like, and it still counts. If you exclude on the role alone, you hand the attacker an identity that your rule ignores.

> [!TIP] Assumed roles
> For an assumed role, `userIdentity.arn` ends in the session name, which the caller chooses on every `AssumeRole`. An attacker who re-assumes the role per request splits the count again. Add a second correlation grouped by `userIdentity.sessionContext.sessionIssuer.arn`, the role itself, with a higher threshold. `userIdentity.accessKeyId` also changes with each temporary session, so keep it for triage and out of `group-by`.

The [AWS root login](/docs/sources#cloud-audit-logs) page maps these CloudTrail names to Elastic's ECS and Sentinel's `AWSCloudTrail` columns. Splunk's AWS add-on keeps them as they are, so the Splunk output runs unchanged.

## IP grouping that still works

You should group by the field the attacker pays to change. Before authentication there is no trusted identity, only a claimed user name, so the source is the only stable key and per-IP counting is right. After authentication the credential is the stable key and the address is free.

| Stage | Stable key | Example |
| --- | --- | --- |
| Before sign-in | Source address or network | [Password spraying](/docs/deeper/spraying), with a tenant-wide rule for rotating sprays |
| After sign-in, cloud API | `userIdentity.arn`, role ARN | This page |
| After sign-in, console session | User and session | Impossible travel, new ASN for a user |

Per-IP grouping after sign-in still has one use: as a second signal. A known identity calling from 11 addresses in a minute is itself unusual. A `value_count` of distinct `sourceIPAddress` per `userIdentity.arn` catches the rotation directly. You'll want to run it next to the enumeration rule, as a careful operator can enumerate from one address, and a noisy one can enumerate from many.

> [!FIELD] Elastic Security Labs, 2026
> Elastic's [CyberStrikeAI write-up](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) reconstructs a 16-day intrusion across four AWS accounts and eight identities from CloudTrail. Six detection rules each caught only part of it. Count per identity, and when one fires, pull every other call that identity made before you triage the alert.

## Which threshold

Ten distinct API names in five minutes is a starting point. Engineers clicking through the console produce bursts of `Describe*` calls, so it's best to run the correlation for a week as a hunt and set your threshold above the busiest human identity. Agents move faster than people. Sysdig's case took 22 seconds for 12 calls. A shorter window with a lower threshold suits them, and fixed time buckets split a burst in two, as the [spraying page](/docs/deeper/spraying#choosing-group-by-and-timespan) explains.

## Hunting tips

Read the access key prefix before you read anything else in the alert. AWS documents `AKIA` as the prefix of a long-term access key and `ASIA` as the prefix of a temporary STS key, as listed in [IAM unique ID prefixes](https://github.com/awsdocs/iam-user-guide/blob/main/doc_source/reference_identifiers.md). An `AKIA` key enumerating from rotating addresses is a leaked static secret you can disable now. An `ASIA` key belongs to a session issued to a role, so you'll also need to find what handed it out and revoke the role's active sessions.

Datadog's [attacker doth persist too much](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/) case shows the pattern outside agent tooling. A leaked `AKIA` key in an organization management account was used from five distinct IP addresses within 150 minutes, and the attacker then built persistence in Identity Center and Lambda. A per-identity count of distinct `sourceIPAddress` values would have grouped those five addresses under one ARN, where per-IP rules saw five quiet sources.

Some of the activity carries no ARN to group on. In Datadog's [ARTEX sightings](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/), each reviewed session opened with unauthenticated S3 reads such as `GetObject` and `ListObjects`, which CloudTrail records with a `userIdentity.type` of `AWSAccount` and an `accountId` of `anonymous`. Group those events by bucket and source address, as in the first row of the table above.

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
- [SigmaHQ: AWS Enumeration of S3 Buckets](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_enum_buckets.yml)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [Datadog Security Labs: The attacker doth persist too much, methinks](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/)
- [AWS: IAM unique ID prefixes](https://github.com/awsdocs/iam-user-guide/blob/main/doc_source/reference_identifiers.md)
- [Datadog Security Labs: On the hunt for ARTEX, understanding agentic attacks in AWS environments](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/)
- [Datadog Security Labs: Beyond valid credentials, how exposed AWS keys are tested for Amazon Bedrock access](https://securitylabs.datadoghq.com/articles/beyond-valid-credentials-how-exposed-aws-keys-are-tested-for-amazon-bedrock-access/)
- [Google Threat Intelligence: ARTEX and Friends, Enter Agentic Offensive Frameworks](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- [Sysdig: AI-assisted cloud intrusion achieves admin access in 8 minutes](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes)
