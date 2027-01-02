# Your first detection

> One CloudTrail detection from start to finish, from the attacker activity and its evidence to a Sigma rule tested with events it must match and ignore.

Source: https://detection.studio/docs/first-detection

Your automation creates AWS access keys as part of its normal work. How can you tell when someone with a stolen session creates one too?

Start with the evidence in CloudTrail and use it to write a Sigma rule. As you edit the rule, you can see it convert to SPL, ES|QL, KQL and SQL. You'll test it against events it should match and others it should ignore, then break it and fix it. The same sequence works with other log sources.

<StudioCta title="Follow along in the Studio" command="uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk rules/">Open the Studio next to this page and paste each rule in as you go. It converts with the same pySigma backends as the examples here.</StudioCta>

## Choose an activity

A stolen AWS session gives an attacker access until the session expires. If they use it to create a long-lived access key for an existing IAM user, the key keeps working even after the session ends or someone resets the user's password.

> [!FIELD] Datadog Stratus Red Team
> Stratus Red Team emulates [creating an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md) as a persistence step, citing Sysdig's SCARLETEEL 2.0 and Permiso's LUCR-3 write-ups. Its detection note warns that the `CreateAccessKey` event "can hardly be considered suspicious by itself", so the rule needs exceptions for the automation that creates keys every day.

A `CreateAccessKey` event is ordinary, so the rule has to be precise about the event and explicit about the accounts allowed to cause it.

## Find the evidence

A new access key reaches CloudTrail as a management event, with `eventSource: iam.amazonaws.com` and `eventName: CreateAccessKey`. The caller is in the nested `userIdentity` object and the user who receives the key is in `requestParameters.userName`, so a key that bob creates for alice shows two different names.

<Flow title="One Stratus run on its way to the test events" :steps="[
  { label: 'stratus detonate', kind: 'process', sub: 'aws.persistence.iam-backdoor-user', group: 'Sandbox AWS account', icon: 'aws' },
  { label: 'IAM API', kind: 'service', sub: 'CreateAccessKey, run ID in the User-Agent', group: 'Sandbox AWS account', icon: 'aws' },
  { label: 'CloudTrail', kind: 'event', sub: 'management event, userIdentity nested', etl: ['extract'], icon: 'aws' },
  { label: 'SIEM index', kind: 'store', sub: 'nesting as your ingest pipeline stores it', etl: ['transform', 'load'] },
  { label: 'Test events', kind: 'file', sub: 'copied beside the rule', accent: true },
]" />

Generate the event and read the field names from it. Names taken from documentation alone can be wrong for your SIEM. In a sandbox account, this command creates an IAM user and its access key, then removes both:

```bash
stratus detonate aws.persistence.iam-backdoor-user --cleanup
```

Stratus puts a per-run correlation ID in the User-Agent of every AWS call, so you can find your run's `CreateAccessKey` in CloudTrail by `userAgent` and copy it into the test events with the nesting your SIEM stores in its index. Rules on `requestParameters` usually break on that nesting.

## Express the logic in Sigma

Written out in words, the logic is an IAM `CreateAccessKey` call from any principal. The allowed principals go in a separate file later. To run the rule in more than one SIEM, write it once in Sigma, the common representation every example in this handbook uses. The [Sigma documentation](https://sigmahq.io/docs/basics/rules.html) covers every key, modifier and condition, and the four parts below are enough to read any rule here.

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

A rule names the log it reads, here Windows process creation, and leaves its location to your [pipeline](https://detection.studio/docs/data-quality/field-mapping). That location can be an index in Splunk, a data stream in Elastic, a table in your data lake or the `SecurityEvent` table in Sentinel.

- [Telemetry requirements](https://detection.studio/docs/coverage/telemetry): The pipeline for each source.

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

The condition combines selections with `and`, `or` and `not`, and `1 of selection_*` refers to several by prefix. The `id`, `level` and other metadata keys matter for review and routing, and [Detection as code](https://detection.studio/docs/detection-as-code) covers them.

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

A conversion that succeeds only proves the syntax. The menu above the query shows the rule in the language of each SIEM, and every backend spells `contains` in its own way. The events below test whether the rule matches the right activity.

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

The fixed rule still gives false positives in production, because your own automation creates access keys too. Every rotation pages someone. A `not` in the rule would work, but the exception is a fact about your accounts, and the rule may be shared or come from SigmaHQ. A [Sigma filter](https://sigmahq.io/docs/meta/filters.html) keeps the exception in its own file. It names the rules it applies to by `id`, and the converter adds its condition whenever it converts one of them.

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

Your rules stay identical to upstream when the exceptions live in a `filters/` folder next to `rules/`. Convert with `--filter filters/`, and review the exceptions in that one place. Keep the attack event in the test set. A later exclusion that swallows it then fails the bar at once.

- [Filtering false positives](https://detection.studio/docs/filtering): How filters match rules, when an exception belongs in a pipeline, and how exceptions expire.

## Rules that stay silent

On a dashboard, a broken rule can look like a quiet network for months. If a rule passes its tests but finds nothing in production, check how your SIEM stores and compares the fields and whether events arrive before the search runs.

| Symptom | Usual cause | Mostly in |
|---|---|---|
| Matches in the docs, not in the SIEM | The field names differ. Your SIEM has `aws.cloudtrail.user_identity.type`, the rule says `userIdentity.type`. Add a [pipeline](https://detection.studio/docs/data-quality/field-mapping). | <SiemIcons ids="splunk,esql,kusto,loki" note="Every SIEM: each stores the same event under its own field names" /> |
| Matches some hosts only | Windows writes the command line into event 4688 only when a [policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) turns it on, and it is off by default. | <SiemIcons ids="splunk,esql,kusto" note="SIEMs that read the Windows Security log. Defender records command lines with its own sensor." /> |
| Fired last week, silent now | Events arrive later than the search looks back. See [Time and missing events](https://detection.studio/docs/time) and Elastic's [look-back guidance](https://www.elastic.co/docs/troubleshoot/security/detection-rules). | <SiemIcons ids="splunk,esql,kusto" note="Scheduled searches that filter on event time: Splunk, Elastic and Sentinel" /> |
| Matches nothing on exact values | The backend compares case-sensitively: Lucene on `keyword` fields, SQLite `LIKE` on non-ASCII letters. See [Elastic](https://detection.studio/docs/elastic). | <SiemIcons ids="esql,sqlite" note="Elastic Lucene keyword fields and SQLite LIKE on non-ASCII text" /> |

The quickest check is to upload a sample of your own events in the [Studio](https://detection.studio/), which lists the rule fields your data doesn't have.

- [Source and field validation](https://detection.studio/docs/data-quality/validation): Check that the logs keep arriving with their fields.
- [Detection health](https://detection.studio/docs/health): Check that deployed rules still fire.
- [Testing detections](https://detection.studio/docs/testing): Turn these events into a test suite.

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
