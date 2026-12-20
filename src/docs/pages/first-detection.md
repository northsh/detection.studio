---
icon: rule
title: Your first detection
description: Write an AWS CloudTrail rule, prove it with events it must match and ignore, and keep exceptions in a filter file.
---

The examples below build two CloudTrail detections end to end: the rule, the events that prove it, and a filter for your own automation. Every rule converts live to SPL, ES|QL and KQL as you edit it. [Anatomy of a detection](/docs/anatomy) explains each part of the rule format.

<StudioCta title="Follow along in the Studio" command="uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk rules/">Open the Studio next to this page and paste each rule in as you go. It converts with the same pySigma backends as the examples here.</StudioCta>

## Root console sign-in

This rule catches a successful console sign-in as the AWS root user, and leaves the failed attempt and the IAM user alone.

```sigma live tutorial targets="splunk,esql,kusto" focus="8-13"
title: AWS root console sign-in
id: 78c75835-1ae6-4570-94f1-8949d29a8b00
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: signin.amazonaws.com
    eventName: ConsoleLogin
    userIdentity.type: Root
    responseElements.ConsoleLogin: Success
  condition: selection
falsepositives:
  - The few account tasks that need the root user
level: high
```
```json events
[
  {"_expect": true, "_note": "Someone signs in to the console as the root user", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "A root sign-in fails with a wrong password", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "203.0.113.50", "responseElements": {"ConsoleLogin": "Failure"}},
  {"_expect": false, "_note": "The IAM user alice signs in to the console", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.10", "responseElements": {"ConsoleLogin": "Success"}}
]
```

Day-to-day work should run under IAM users or roles, not root. AWS [recommends against](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html) using the root user even for administrative work. Since root is needed for a [few account tasks](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html) and nothing else, every sign-in deserves a look at `high`.

The negative events matter as much as the positive one. Delete `responseElements.ConsoleLogin: Success` and the failed sign-in matches too, so the events bar drops to 2/3 as expected.

## Prove it with events

A rule that converts can still match the wrong events. Test events show you in seconds, before your on-call analyst finds out at 3am. The rule below should catch a new access key being created, a common way for an attacker to keep access to an AWS account.

> [!TASK] Fix the rule
> The list and delete events are false positives. Before reading on, change one line of the rule until every event behaves as expected.

```sigma live tutorial targets="splunk,esql,kusto" focus="7"
title: AWS access key created
id: b267c62c-42d9-4f1b-8f64-e98c63485918
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName|contains: AccessKey
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A stolen session creates a second access key for alice", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "198.51.100.23"},
  {"_expect": false, "_note": "An administrator lists alice's access keys", "eventSource": "iam.amazonaws.com", "eventName": "ListAccessKeys", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/carol"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "203.0.113.10"},
  {"_expect": false, "_note": "An administrator deletes an old access key", "eventSource": "iam.amazonaws.com", "eventName": "DeleteAccessKey", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/carol"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "203.0.113.10"}
]
```

`contains` also matches `ListAccessKeys` and `DeleteAccessKey`. Match the exact event name instead.

```yaml
eventName: CreateAccessKey
```

> [!FIELD] Datadog Stratus Red Team
> Stratus Red Team emulates [creating an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md) as a persistence step, citing Sysdig's SCARLETEEL 2.0 and Permiso's LUCR-3 write-ups. Its detection note warns that the `CreateAccessKey` event "can hardly be considered suspicious by itself", so the rule needs exceptions for the automation that creates keys every day.

A real detonation proves the field names. In a sandbox account, `stratus detonate aws.persistence.iam-backdoor-user --cleanup` creates an IAM user and its access key, then removes both. Stratus puts a per-run correlation ID in the User-Agent of every AWS call, so you can find your run's `CreateAccessKey` in CloudTrail by `userAgent` and paste it into the test events with the nesting your SIEM stores in its index. Rules on `requestParameters` usually break on that nesting. [Testing detections](/docs/testing) covers recorded attacks in more depth.

## Exclude false positives

Your own automation creates access keys too. A `not` in the rule would work, but the exception is a fact about your accounts, and the rule may be shared or come from SigmaHQ. A [Sigma filter](https://sigmahq.io/docs/meta/filters.html) keeps the exception in its own file. It names the rules it applies to by `id`, and the converter adds its condition whenever it converts one of them.

> [!TASK] Finish the filter
> The filter covers the key rotation role, but an onboarding role also creates keys. Before reading on, add it in the filter tab.

```sigma live tutorial targets="splunk,esql,kusto" focus="2"
title: AWS access key created
id: b267c62c-42d9-4f1b-8f64-e98c63485918
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A stolen session creates a second access key for alice", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "198.51.100.23"},
  {"_expect": false, "_note": "The ExampleKeyRotation role replaces a 90-day-old key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/rotate-alice"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "203.0.113.80"},
  {"_expect": false, "_note": "The ExampleOnboarding role gives a new user their first key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/new-dave"}, "requestParameters": {"userName": "dave"}, "sourceIPAddress": "203.0.113.80"}
]
```
```yaml filter focus="6-10"
title: Our key automation
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - b267c62c-42d9-4f1b-8f64-e98c63485918 # AWS access key created
  selection:
    userIdentity.arn|startswith: 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
  condition: not selection
```

Add the onboarding role as a second value. Every rule in the filter's `rules:` list picks up the change.

```diff [filters/our-automation.yml]
   selection:
-    userIdentity.arn|startswith: 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
+    userIdentity.arn|startswith:
+      - 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
+      - 'arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/'
```

> [!WARNING] Pin the whole role
> `userIdentity.arn|contains: 'KeyRotation'` also passes a role an attacker names `NotKeyRotation`. Match from the start of the ARN, account ID included, and see [Choosing the key](/docs/writing#choosing-the-key) for other fields.

Keep filters in a `filters/` folder next to `rules/`, convert with `--filter filters/`, and the rules stay identical to upstream while your exceptions live in one reviewed place. [Filtering false positives](/docs/filtering) covers how filters match rules, when an exception belongs in a pipeline instead, and how exceptions expire.

## Rules that stay silent

A silent rule raises no error. On a dashboard it looks the same as a quiet network, and you can miss it for months. When a rule passes its test events and finds nothing in production, look for one of these causes.

| Symptom | Usual cause | Mostly in |
|---|---|---|
| Matches in the docs, not in the SIEM | The field names differ. Your SIEM has `aws.cloudtrail.user_identity.type`, the rule says `userIdentity.type`. Add a [pipeline](/docs/schemas). | <SiemIcons ids="splunk,esql,kusto,loki" note="Every SIEM: each stores the same event under its own field names" /> |
| Matches some hosts only | Windows writes the command line into event 4688 only when a [policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) turns it on, and it is off by default. | <SiemIcons ids="splunk,esql,kusto" note="SIEMs that read the Windows Security log. Defender records command lines with its own sensor." /> |
| Fired last week, silent now | Events arrive later than the search looks back. See [Time and missing events](/docs/time) and Elastic's [look-back guidance](https://www.elastic.co/docs/troubleshoot/security/detection-rules). | <SiemIcons ids="splunk,esql,kusto" note="Scheduled searches that filter on event time: Splunk, Elastic and Sentinel" /> |
| Matches nothing on exact values | The backend compares case-sensitively: Lucene on `keyword` fields, SQLite `LIKE` on non-ASCII letters. See [Elastic](/docs/elastic). | <SiemIcons ids="esql,sqlite" note="Elastic Lucene keyword fields and SQLite LIKE on non-ASCII text" /> |

The quickest check is to upload a sample of your own events in the [Studio](/), which lists the rule fields your data doesn't have. [Data quality](/docs/data-quality) and [Detection health](/docs/health) cover the checks that keep running after deployment.

## References

- [SigmaHQ: AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml)
- [AWS: AWS account root user](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html)
- [AWS: Tasks that require root user credentials](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html)
- [AWS: CloudTrail sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
- [Stratus Red Team: Usage](https://github.com/DataDog/stratus-red-team/blob/main/docs/user-guide/usage.md)
- [Stratus Red Team: Create an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md)
- [Microsoft: Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- [Elastic: Troubleshoot detection rules](https://www.elastic.co/docs/troubleshoot/security/detection-rules)
