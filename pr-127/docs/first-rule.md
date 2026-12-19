# Getting started with Sigma

> Write a rule for AWS root sign-ins, prove it with test events and keep false positives out with a filter.

Source: https://detection.studio/docs/first-rule

Sigma is a YAML format for detection rules, and a converter turns each rule into the query language of your SIEM. On this page you'll write two short rules against AWS CloudTrail, test them against events, and then move the exceptions for your own automation out of the rules and into a file of their own.

> [!TIP] Short version
> 1. Write the rule against a [standard log source](https://sigmahq.io/docs/basics/log-sources.html), with the field names the log itself uses.
> 2. Keep events the rule must match, and events it must ignore, next to it.
> 3. Put exceptions for your own tools and accounts in a filter file, and convert with `sigma convert -t splunk --filter filters/ rules/`.

<StudioCta title="Follow along in the Studio" command="uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk rules/">Open the Studio next to this page and paste each rule in as you go. It converts with the same pySigma backends as the examples here.</StudioCta>

<Cards>
<Card title="Sigma documentation" icon="book" href="https://sigmahq.io/docs/basics/rules.html">Every key, modifier and condition, and the specification behind them.</Card>
</Cards>

## The rule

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

The rule matches the successful root sign-in and leaves the failed attempt and the IAM user alone. Each part of the rule plays a role in that, so you'll take them one at a time below.

<Steps>

### logsource

```yaml
logsource:
  product: aws
  service: cloudtrail
```

Your rule only names the log. Where that log lives is a fact about your SIEM, so your [pipeline](https://detection.studio/docs/pipelines) supplies it, whether that is an index in Splunk, a data stream in Elastic or the `AWSCloudTrail` table in Sentinel. [Log sources](https://detection.studio/docs/sources#cloud-audit-logs) shows the pipeline for each.

> [!WARNING] Use a standard log source
> If you use a custom name such as `service: aws_logs`, it converts without an error, but the pipelines don't know where to find it, so your query searches every log or none.

### Selections

```yaml
selection:
  eventSource: signin.amazonaws.com
  eventName: ConsoleLogin
  userIdentity.type: Root
  responseElements.ConsoleLogin: Success
```

Keys you put in one map must all match, while the items of a list match if any one of them does. A dot lets you reach into a nested field, so `userIdentity.type` reads `type` inside `userIdentity`, which is how CloudTrail writes it.

### Modifiers

You add a modifier after `|` to change how a value is compared. Without one, the field must equal the value, ignoring case.

| Modifier | What it matches | Example |
|---|---|---|
| `contains` | The value anywhere in the field | `userAgent\|contains: 'kali'` |
| `startswith`, `endswith` | The value at the start or end | `userIdentity.arn\|endswith: ':root'` |
| `all` | Every value in the list, instead of any one | `requestParameters\|contains\|all: [...]` |
| `re` | A regular expression | `eventName\|re: '^(Get\|List)'` |
| `cidr` | An IPv4 or IPv6 range | `sourceIPAddress\|cidr: 10.0.0.0/8` |
| `exists` | The presence of a field, whatever its value | `errorCode\|exists: true` |

You'll find a dozen more in the [full list](https://sigmahq.io/docs/basics/modifiers.html), including `cased` for a case-sensitive match. Some backends compare case-sensitively even without it, and the [Elastic](https://detection.studio/docs/elastic) and [SQLite](https://detection.studio/docs/sqlite) pages show you where that bites.

### condition

```yaml
condition: selection
```

You combine selections in the condition with `and`, `or` and `not`. Once a rule grows several selections, `1 of selection_*` refers to them by prefix, so you don't have to list each one.

### Metadata

| Field | Used for |
|---|---|
| `id` | A UUID that filters, tuning and tickets refer to. Don't reuse one. |
| `level` | Routes the alert. Reserve `high` and `critical` for alerts that should wake someone up. |
| `falsepositives` | Known benign causes, so you check those first when it fires. |

> [!NOTE] Why root sign-ins rate high
> AWS [recommends against](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html) using the root user for everyday tasks, even administrative ones. You need root for only a [few account tasks](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html), so every sign-in deserves a look.

</Steps>

## Prove it with events

A rule that converts can still match the wrong events, and you'll want to find that out while you're writing it, before your on-call analyst does. Test events do that job. The rule below should catch a new access key being created, a common way for an attacker to keep access to your AWS account after the first break-in.

> [!TASK] Fix the rule
> Two events are false positives. Before reading on, change one line of the rule until every event behaves as expected.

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

`contains` also matches `ListAccessKeys` and `DeleteAccessKey`, because both names include `AccessKey`. You fix it by matching the exact event name.

```yaml
eventName: CreateAccessKey
```

> [!FIELD] Datadog Stratus Red Team
> Stratus Red Team emulates [creating an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md) as a persistence step, citing Sysdig's SCARLETEEL 2.0 and Permiso's LUCR-3 write-ups. Its detection note warns that the `CreateAccessKey` event "can hardly be considered suspicious by itself", which is why your rule needs exceptions for the automation that creates keys every day.

Hand-written events prove the logic, and a real detonation proves the field names. In a sandbox account, `stratus detonate aws.persistence.iam-backdoor-user --cleanup` creates the IAM user and its access key, then removes both. Stratus puts a per-run correlation ID in the User-Agent of every AWS call it makes, so you can find your run's `CreateAccessKey` in CloudTrail by its `userAgent` field and paste that event into the rule's test events. You get the exact nesting your SIEM stores, which is where rules on `requestParameters` usually go wrong.

## Exclude false positives

Your own automation creates access keys too, and every one of those shows as a **False positive**. You could add a `not` to the rule, but the exception is a fact about your accounts rather than about the attack, and you may share the rule with other teams or have taken it from SigmaHQ in the first place. You're better off with a [Sigma filter](https://sigmahq.io/docs/meta/filters.html), which keeps the exception in its own file. It names the rules it applies to by `id`, and the converter adds its condition whenever it converts one of them.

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

You only need to add the onboarding role as a second value. Every rule in the filter's `rules:` list picks up the change, and you don't touch the rule files.

```diff [filters/our-automation.yml]
   selection:
-    userIdentity.arn|startswith: 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
+    userIdentity.arn|startswith:
+      - 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
+      - 'arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/'
```

> [!WARNING] Pin the whole role
> `userIdentity.arn|contains: 'KeyRotation'` also passes a role an attacker names `NotKeyRotation`. Match from the start of the ARN, account ID included, and see [Choosing the key](https://detection.studio/docs/principles/behaviour#choosing-the-key) for other fields.

Keep your filters in a `filters/` folder next to `rules/` and pass it with `--filter filters/`. The [Filters](https://detection.studio/docs/pipelines/filters) page goes further into how they match rules and when you're better off putting an exception in a pipeline.

## Rules that stay silent

A silent rule looks the same as a quiet network, so you can miss it for months. When your rule passes its test events and still finds nothing in production, the rule and your logs disagree about something, and the table below lists the usual suspects.

| Symptom | Usual cause | Mostly in |
|---|---|---|
| Matches in the docs, not in the SIEM | The field names differ. Your SIEM has `aws.cloudtrail.user_identity.type`, the rule says `userIdentity.type`. Add a [pipeline](https://detection.studio/docs/pipelines). | <SiemIcons ids="splunk,esql,kusto,loki" note="Every SIEM: each stores the same event under its own field names" /> |
| Matches some hosts only | Windows writes the command line into event 4688 only when a [policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) turns it on, and it is off by default. | <SiemIcons ids="splunk,esql,kusto" note="SIEMs that read the Windows Security log. Defender records command lines with its own sensor." /> |
| Fired last week, silent now | Events arrive later than the search looks back. See [late events](https://detection.studio/docs/late-events) and Elastic's [look-back guidance](https://www.elastic.co/docs/troubleshoot/security/detection-rules). | <SiemIcons ids="splunk,esql,kusto" note="Scheduled searches that filter on event time: Splunk, Elastic and Sentinel" /> |
| Matches nothing on exact values | The backend compares case-sensitively: Lucene on `keyword` fields, SQLite `LIKE` on non-ASCII letters. See [Elastic](https://detection.studio/docs/elastic). | <SiemIcons ids="esql,sqlite" note="Elastic Lucene keyword fields and SQLite LIKE on non-ASCII text" /> |

Your quickest check is to upload a sample of your own events in the [Studio](https://detection.studio/), which lists the rule fields your data doesn't have. After that, keep the test events with the rule so the next change can't break it without someone noticing. [Testing in CI](https://detection.studio/docs/ci) runs them against your SIEM's pipelines on every pull request.

## References

- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [Sigma conditions](https://sigmahq.io/docs/basics/conditions.html)
- [Sigma log sources](https://sigmahq.io/docs/basics/log-sources.html)
- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
- [SigmaHQ: AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml)
- [AWS: AWS account root user](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html)
- [AWS: Tasks that require root user credentials](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html)
- [AWS: CloudTrail sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [Stratus Red Team: Usage](https://github.com/DataDog/stratus-red-team/blob/main/docs/user-guide/usage.md)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [Stratus Red Team: Create an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md)
- [Microsoft: Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- [Elastic: Troubleshoot detection rules](https://www.elastic.co/docs/troubleshoot/security/detection-rules)
