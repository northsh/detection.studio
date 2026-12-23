# Your first detection

> One CloudTrail detection from start to finish, from the attacker activity and its evidence to a Sigma rule tested with events it must match and ignore.

Source: https://detection.studio/docs/first-detection

The sections below build one AWS CloudTrail detection in the order you would build any other. You choose the activity, find its evidence, write the logic, convert it, test it with events it must match and ignore, then break it and fix it. Every rule converts live to SPL, ES|QL, KQL and SQL as you edit it.

<StudioCta title="Follow along in the Studio" command="uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk rules/">Open the Studio next to this page and paste each rule in as you go. It converts with the same pySigma backends as the examples here.</StudioCta>

## Choose an activity

An attacker who steals an AWS session wants access that keeps working after it. Creating a long-lived access key for an existing IAM user gives them that, and the key stays valid when the stolen session expires or the user's password is reset.

> [!FIELD] Datadog Stratus Red Team
> Stratus Red Team emulates [creating an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md) as a persistence step, citing Sysdig's SCARLETEEL 2.0 and Permiso's LUCR-3 write-ups. Its detection note warns that the `CreateAccessKey` event "can hardly be considered suspicious by itself", so the rule needs exceptions for the automation that creates keys every day.

That warning shapes the rest of the example. The event itself is ordinary, so the rule has to be precise about the event and explicit about the accounts allowed to cause it.

## Find the evidence

CloudTrail records every IAM API call as a management event. A new key arrives with `eventSource: iam.amazonaws.com` and `eventName: CreateAccessKey`. The caller is in the nested `userIdentity` object and the user who receives the key is in `requestParameters.userName`, so a key that bob creates for alice shows two different names.

<Flow title="One Stratus run on its way to the test events" :steps="[
  { label: 'stratus detonate', kind: 'process', sub: 'aws.persistence.iam-backdoor-user', group: 'Sandbox AWS account', icon: 'aws' },
  { label: 'IAM API', kind: 'service', sub: 'CreateAccessKey, run ID in the User-Agent', group: 'Sandbox AWS account', icon: 'aws' },
  { label: 'CloudTrail', kind: 'event', sub: 'management event, userIdentity nested', etl: ['extract'], icon: 'aws' },
  { label: 'SIEM index', kind: 'store', sub: 'nesting as your ingest pipeline stores it', etl: ['transform', 'load'] },
  { label: 'Test events', kind: 'file', sub: 'copied beside the rule', accent: true },
]" />

Don't trust field names from documentation alone. In a sandbox account, `stratus detonate aws.persistence.iam-backdoor-user --cleanup` creates an IAM user and its access key, then removes both. Stratus puts a per-run correlation ID in the User-Agent of every AWS call, so you can find your run's `CreateAccessKey` in CloudTrail by `userAgent` and copy it into the test events with the nesting your SIEM stores in its index. Rules on `requestParameters` usually break on that nesting.

## Express the logic in Sigma

Written out in words, the logic is an IAM `CreateAccessKey` call from any principal. Which principals are allowed is a fact about your accounts, so it goes in a separate file later. To run the rule in more than one SIEM, write it once in Sigma, the common representation every example in this handbook uses. The [Sigma documentation](https://sigmahq.io/docs/basics/rules.html) covers every key, modifier and condition, and the four parts below are enough to read any rule here.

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

The rule looks for `whoami.exe` started by a web server, often the first command an attacker runs after landing a [web shell](https://attack.mitre.org/techniques/T1505/003/). Add `'\nginx.exe'` to the parent list and watch how each language spells the same change. [Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) run the same rules straight over EVTX files during an investigation.

### logsource

The rule only names the log, here Windows process creation. Where that log lives is a fact about your SIEM, so your [pipeline](https://detection.studio/docs/data-quality/field-mapping) supplies it, whether that's an index in Splunk, a data stream in Elastic, a table in your data lake or the `AWSCloudTrail` table in Sentinel. [Telemetry requirements](https://detection.studio/docs/coverage/telemetry) shows the pipeline for each source.

> [!WARNING] Use a standard log source
> A custom name such as `service: aws_logs` converts without an error, but the pipelines can't find it, so the query searches every log or none. Pick one from the [standard log sources](https://sigmahq.io/docs/basics/log-sources.html).

### Selections and modifiers

Keys in one map must all match, and the items of a list match if any one does. In the rule above, `ParentImage` and `Image` must both match, and the parent can be any of the three web servers. Without a modifier the field must equal the value, ignoring case. A modifier after `|`, such as `endswith`, changes the comparison, and the [modifier reference](https://sigmahq.io/docs/basics/modifiers.html) lists the rest.

### Root console sign-in

A dot reaches into a nested field, so `userIdentity.type` reads `type` inside `userIdentity`, as CloudTrail writes it. This rule catches a successful console sign-in as the AWS root user, and leaves the failed attempt and the IAM user alone.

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

AWS [recommends against](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html) using the root user even for administrative work, and root is needed for a [few account tasks](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html) only, so every sign-in deserves a look at `high`. Delete `responseElements.ConsoleLogin: Success` and the failed sign-in matches too, so the events bar drops to 2/3 as expected.

### condition

The condition combines selections with `and`, `or` and `not`, and `1 of selection_*` refers to several by prefix. The `id`, `level` and other metadata keys matter for review and routing, and [Detection as code](https://detection.studio/docs/detection-as-code) covers them.

## Prove it with events

A rule that converts can still match the wrong events. Test events show you in seconds, before your on-call analyst finds out at 3am. Here is a first attempt at the access key rule, with one event it must match and two it must ignore.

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

The menu above the query shows the rule in the language of each SIEM. Every backend spells `contains` in its own syntax, but they all ask the same question. A conversion that succeeds proves the syntax. The events below test whether the question is the right one.

### A positive event

The first event is the attack, bob's stolen session creating a key for alice. It matches, so the rule can see the activity it was written for. Without a positive event, a rule can pass every negative test while matching nothing at all.

### Negative events

`contains` also matches `ListAccessKeys` and `DeleteAccessKey`, which administrators call every day, so the bar shows 1/3 as expected.

> [!SUCCESS]- Show the answer
> Match the exact event name.
>
> ```yaml
> eventName: CreateAccessKey
> ```

## Exclude false positives

The fixed rule then fails in production in a quieter way. Your own automation creates access keys too, and every rotation pages someone. A `not` in the rule would work, but the exception is a fact about your accounts, and the rule may be shared or come from SigmaHQ. A [Sigma filter](https://sigmahq.io/docs/meta/filters.html) keeps the exception in its own file. It names the rules it applies to by `id`, and the converter adds its condition whenever it converts one of them.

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
> `userIdentity.arn|contains: 'KeyRotation'` also passes a role an attacker names `NotKeyRotation`. Match from the start of the ARN, account ID included, and see [Filtering false positives](https://detection.studio/docs/filtering) for other fields.

Keep filters in a `filters/` folder next to `rules/`, convert with `--filter filters/`, and the rules stay identical to upstream while your exceptions stay in one reviewed place. The attack event stays in the test set, so a later exclusion that swallows it fails the bar at once. [Filtering false positives](https://detection.studio/docs/filtering) covers how filters match rules, when an exception belongs in a pipeline instead, and how exceptions expire.

## Rules that stay silent

A silent rule raises no error. On a dashboard it looks the same as a quiet network, and you can miss it for months. When a rule passes its test events and finds nothing in production, look for one of these causes.

| Symptom | Usual cause | Mostly in |
|---|---|---|
| Matches in the docs, not in the SIEM | The field names differ. Your SIEM has `aws.cloudtrail.user_identity.type`, the rule says `userIdentity.type`. Add a [pipeline](https://detection.studio/docs/data-quality/field-mapping). | <SiemIcons ids="splunk,esql,kusto,loki" note="Every SIEM: each stores the same event under its own field names" /> |
| Matches some hosts only | Windows writes the command line into event 4688 only when a [policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) turns it on, and it is off by default. | <SiemIcons ids="splunk,esql,kusto" note="SIEMs that read the Windows Security log. Defender records command lines with its own sensor." /> |
| Fired last week, silent now | Events arrive later than the search looks back. See [Time and missing events](https://detection.studio/docs/time) and Elastic's [look-back guidance](https://www.elastic.co/docs/troubleshoot/security/detection-rules). | <SiemIcons ids="splunk,esql,kusto" note="Scheduled searches that filter on event time: Splunk, Elastic and Sentinel" /> |
| Matches nothing on exact values | The backend compares case-sensitively: Lucene on `keyword` fields, SQLite `LIKE` on non-ASCII letters. See [Elastic](https://detection.studio/docs/elastic). | <SiemIcons ids="esql,sqlite" note="Elastic Lucene keyword fields and SQLite LIKE on non-ASCII text" /> |

The quickest check is to upload a sample of your own events in the [Studio](https://detection.studio/), which lists the rule fields your data doesn't have. [Source and field validation](https://detection.studio/docs/data-quality/validation) and [Detection health](https://detection.studio/docs/health) cover the checks that keep running after deployment, and [Testing detections](https://detection.studio/docs/testing) turns these events into a test suite.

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
