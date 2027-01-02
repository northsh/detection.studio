---
icon: rule
title: Your first detection
description: One CloudTrail detection from start to finish, from the attacker activity and its evidence to a Sigma rule tested with events it must match and ignore.
---

An alert tells you that someone has requested a new AWS access key. Your automation does that every time it rotates a key, but someone with a stolen session could make the same request. Before you decide when to alert, it helps to see how CloudTrail records who made the request and who received the key.

We'll use one of those events to write a Sigma rule and a few more to test which requests it picks up. As you edit the rule you can see it convert to SPL, ES|QL, KQL and SQL. Later you'll deliberately break it and use the test results to work out what went wrong. You can follow the same sequence with other log sources.

<StudioCta title="Follow along in the Studio" command="uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk rules/">Open the Studio next to this page and paste each rule in as you go. It converts with the same pySigma backends as the examples here.</StudioCta>

## Choose an activity

A stolen session eventually expires. If someone uses it to create a long-lived access key for an existing IAM user before that happens, the key will keep working even after the session ends or someone resets the user's password.

> [!FIELD] Datadog Stratus Red Team
> Stratus Red Team emulates [creating an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md) as a persistence step, citing Sysdig's SCARLETEEL 2.0 and Permiso's LUCR-3 write-ups. Its detection note warns that the `CreateAccessKey` event "can hardly be considered suspicious by itself", so the rule needs exceptions for the automation that creates keys every day.

A `CreateAccessKey` event gives you a starting point for the detection. First check that you can recognise the request itself. Once that works, you can decide which accounts are authorised to make it.

## Find the evidence

Suppose bob creates a key for alice. Whose name will you see? CloudTrail records a management event with `eventSource: iam.amazonaws.com` and `eventName: CreateAccessKey`. To tell the two people apart, look for bob in the nested `userIdentity` object and alice in `requestParameters.userName`.

<Flow title="One Stratus run on its way to the test events" :steps="[
  { label: 'stratus detonate', kind: 'process', sub: 'aws.persistence.iam-backdoor-user', group: 'Sandbox AWS account', icon: 'aws' },
  { label: 'IAM API', kind: 'service', sub: 'CreateAccessKey, run ID in the User-Agent', group: 'Sandbox AWS account', icon: 'aws' },
  { label: 'CloudTrail', kind: 'event', sub: 'management event, userIdentity nested', etl: ['extract'], icon: 'aws' },
  { label: 'SIEM index', kind: 'store', sub: 'nesting as your ingest pipeline stores it', etl: ['transform', 'load'] },
  { label: 'Test events', kind: 'file', sub: 'copied beside the rule', accent: true },
]" />

Your SIEM may store those fields under different names from the ones you see in the documentation. To get an example you can inspect, run the following command in a sandbox account. It creates an IAM user and an access key, then removes both.

```bash
stratus detonate aws.persistence.iam-backdoor-user --cleanup
```

Stratus includes a correlation ID for the run in the User-Agent of each AWS call. Find your `CreateAccessKey` event in CloudTrail by searching `userAgent`, then look at how the event appears in your SIEM. Preserve that nesting when you copy it into the test set. A small difference in how the SIEM stores `requestParameters` can be enough to prevent a match.

## Express the logic in Sigma

For now, the rule should recognise an IAM `CreateAccessKey` call from any principal. We'll keep the list of approved callers in a separate file. Writing the detection in Sigma lets you use the same logic across several SIEMs.

Before returning to CloudTrail, it's worth seeing how the parts of a rule fit together in a process creation event. The four parts below will help you read the examples throughout the handbook. The [Sigma documentation](https://sigmahq.io/docs/basics/rules.html) covers the full set of keys, modifiers and conditions.

### One rule, five languages

If you run Splunk and Sentinel, you write each detection twice, in SPL and KQL, and keep the copies in step by hand. Sigma is a YAML format for the detection logic itself, and the pySigma converter turns each rule into the query language of whichever SIEM you run.

```sigma live stacked tutorial targets="splunk,esql,kusto@microsoft_xdr,loki,sqlite" focus="6-12"
title: Whoami spawned by a web server
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\tomcat9.exe'
    Image|endswith: '\whoami.exe'
  condition: selection
level: high
```

`whoami.exe` started by a web server is often the first command an attacker runs after landing a [web shell](https://attack.mitre.org/techniques/T1505/003/). Add `'\nginx.exe'` to the parent list and watch how each language spells the same change. [Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) run the same rules straight over EVTX files during an investigation.

### logsource

A rule names the log it reads, here Windows process creation, and leaves its location to your [pipeline](/docs/data-quality/field-mapping). That location can be an index in Splunk, a data stream in Elastic, a table in your data lake or the `SecurityEvent` table in Sentinel.

<Cards>
<Card href="/docs/coverage/telemetry">The pipeline for each source.</Card>
</Cards>

> [!WARNING] Use a standard log source
> A custom name such as `service: aws_logs` converts without an error, but the pipelines can't find it, so the query searches every log or none. Pick one from the [standard log sources](https://sigmahq.io/docs/basics/log-sources.html).

### Selections and modifiers

Keys in one map must all match, and the items of a list match if any one does. In the rule above, `ParentImage` and `Image` must both match, and the parent can be any of the three web servers. Without a modifier the field must equal the value, ignoring case. A modifier after `|`, such as `endswith`, changes the comparison, and the [modifier reference](https://sigmahq.io/docs/basics/modifiers.html) lists the rest.

### Root console sign-in

Only a successful console sign-in as the AWS root user should match below, and the failed attempt and the IAM user should not. A dot reaches into a nested field, so `userIdentity.type` reads `type` inside `userIdentity`.

```sigma live tutorial focus="8-13"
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

Every root sign-in deserves a look at `high`. AWS [recommends against](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html) using the root user even for administrative work, and root is needed for a [few account tasks](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html) only. Delete `responseElements.ConsoleLogin: Success` and the failed sign-in matches too, so the events bar drops to 2/3 as expected.

### condition

The condition combines selections with `and`, `or` and `not`, and `1 of selection_*` refers to several by prefix. The `id`, `level` and other metadata keys matter for review and routing, and [Detection as code](/docs/detection-as-code) covers them.

## Prove it with events

Now try the access key rule against three events. Even if the rule converts successfully, it still has to pick out the one event you want and ignore the other two.

> [!TASK] Fix the rule
> The list and delete events are false positives. Before reading on, change one line of the rule until every event behaves as expected.

```sigma live tutorial focus="7"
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
```yaml pipeline target="kusto" focus="7-9"
name: CloudTrail in Sentinel
priority: 100
transformations:
  - id: cloudtrail_columns
    type: field_name_mapping
    mapping:
      eventSource: EventSource
      eventName: EventName
      userIdentity.arn: UserIdentityArn
postprocessing:
  - id: cloudtrail_table
    type: simple_template
    template: |-
      AWSCloudTrail
      | where {query}
```

### Converted queries

Try switching targets. The menu above the query lets you see how each backend translates `contains`, even though the rule you wrote hasn't changed. A successful conversion tells you the backend accepted that rule. The events below answer a different question about which requests it recognises.

### A positive event

Without a positive event, a rule can pass every negative test while matching nothing at all. The first event here is the attack, bob's stolen session creating a key for alice. It matches, so the rule sees the activity it was written for.

### Negative events

`contains` also matches `ListAccessKeys` and `DeleteAccessKey`, which administrators call every day, so the bar shows 1/3 as expected.

> [!SUCCESS]- Show the answer
> Match the exact event name.
>
> ```yaml
> eventName: CreateAccessKey
> ```

## Exclude false positives

Think back to the automation that rotates your access keys. The revised rule still picks up each rotation, which could mean waking someone up for routine work. You could add a `not` condition to the rule, but another team using the same rule might have a different set of approved callers.

A [Sigma filter](https://sigmahq.io/docs/meta/filters.html) lets you keep those local exceptions in their own file, even when the rule comes from SigmaHQ. The filter lists each rule by `id` so the converter knows which queries should include the extra condition.

> [!TASK] Finish the filter
> The filter covers the key rotation role, but an onboarding role also creates keys. Before reading on, add it in the filter tab.

```sigma live tutorial focus="2"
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
```yaml pipeline target="kusto" focus="7-9"
name: CloudTrail in Sentinel
priority: 100
transformations:
  - id: cloudtrail_columns
    type: field_name_mapping
    mapping:
      eventSource: EventSource
      eventName: EventName
      userIdentity.arn: UserIdentityArn
postprocessing:
  - id: cloudtrail_table
    type: simple_template
    template: |-
      AWSCloudTrail
      | where {query}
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

## Fix and retest

> [!SUCCESS]- Show the answer
> Add the onboarding role as a second value, then check that the bar shows 3/3 again. Every rule in the filter's `rules:` list picks up the change.
>
> ```diff [filters/our-automation.yml]
>    selection:
> -    userIdentity.arn|startswith: 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
> +    userIdentity.arn|startswith:
> +      - 'arn:aws:sts::111122223333:assumed-role/ExampleKeyRotation/'
> +      - 'arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/'
> ```

> [!WARNING] Pin the whole role
> `userIdentity.arn|contains: 'KeyRotation'` also passes a role an attacker names `NotKeyRotation`. Match from the start of the ARN, account ID included, and see [Filtering false positives](/docs/filtering) for other fields.

Your rules stay identical to upstream when the exceptions live in a `filters/` folder next to `rules/`. Convert with `--filter filters/`, and review the exceptions in that one place. Leave the attack event in the test set. If someone later broadens an exclusion to cover the very request you meant to catch, the change in the results bar will tell you which test to investigate.

<Cards>
<Card href="/docs/filtering">How filters match rules, when an exception belongs in a pipeline, and how exceptions expire.</Card>
</Cards>

## Rules that stay silent

On a dashboard, a broken rule can look like a quiet network for months. If a rule passes its tests but finds nothing in production, check how your SIEM stores and compares the fields and whether events arrive before the search runs.

| Symptom | Usual cause | Mostly in |
|---|---|---|
| Matches in the docs, not in the SIEM | The field names differ. Your SIEM has `aws.cloudtrail.user_identity.type`, the rule says `userIdentity.type`. Add a [pipeline](/docs/data-quality/field-mapping). | <SiemIcons ids="splunk,esql,kusto,loki" note="Every SIEM: each stores the same event under its own field names" /> |
| Matches some hosts only | Windows writes the command line into event 4688 only when a [policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) turns it on, and it is off by default. | <SiemIcons ids="splunk,esql,kusto" note="SIEMs that read the Windows Security log. Defender records command lines with its own sensor." /> |
| Fired last week, silent now | Events arrive later than the search looks back. See [Time and missing events](/docs/time) and Elastic's [look-back guidance](https://www.elastic.co/docs/troubleshoot/security/detection-rules). | <SiemIcons ids="splunk,esql,kusto" note="Scheduled searches that filter on event time: Splunk, Elastic and Sentinel" /> |
| Matches nothing on exact values | The backend compares case-sensitively: Lucene on `keyword` fields, SQLite `LIKE` on non-ASCII letters. See [Elastic](/docs/elastic). | <SiemIcons ids="esql,sqlite" note="Elastic Lucene keyword fields and SQLite LIKE on non-ASCII text" /> |

The quickest check is to upload a sample of your own events in the [Studio](/), which lists the rule fields your data doesn't have.

<Cards>
<Card href="/docs/data-quality/validation">Check that the logs keep arriving with their fields.</Card>
<Card href="/docs/health">Check that deployed rules still fire.</Card>
<Card href="/docs/testing">Turn these events into a test suite.</Card>
</Cards>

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
- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [Sigma log sources](https://sigmahq.io/docs/basics/log-sources.html)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
