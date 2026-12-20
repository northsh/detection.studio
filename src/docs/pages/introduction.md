---
icon: rule
title: Introduction
description: Convert one Sigma rule for five SIEMs, then write an AWS rule with test events and a filter and run it with sigma-cli.
---

Every example in these docs is a Sigma rule that converts in your browser as you edit it, on the same pySigma backends you'd run in CI. To ship rules to your own SIEM you need [uv](https://docs.astral.sh/uv/) for sigma-cli, or the Studio.

> [!TIP] Do this
> 1. Edit the first rule below and watch five query languages change with it.
> 2. Write your own rule against a [standard log source](https://sigmahq.io/docs/basics/log-sources.html), with test events it must match and must ignore.
> 3. Put exceptions for your own tools in a filter file, and convert with `sigma convert -t splunk --filter filters/ rules/`.

<Cards>
<Card title="Sigma documentation" icon="book" href="https://sigmahq.io/docs/basics/rules.html">Every key, modifier and condition, and the specification behind them.</Card>
</Cards>

## One rule, five languages

If you run Splunk and Sentinel, you write each detection twice, in SPL and KQL, and keep the copies in step by hand. [Sigma](https://sigmahq.io/docs/basics/rules.html) is a YAML format for the detection logic itself, and the pySigma converter turns each rule into the query language of whichever SIEM you run.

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

The rule looks for `whoami.exe` started by a web server, often the first command an attacker runs after landing a [web shell](https://attack.mitre.org/techniques/T1505/003/). Add `'\nginx.exe'` to the parent list and watch how each language spells the same change.

> [!FIELD] Microsoft Security, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's hunting guidance included a query for [processes started by the IIS worker process](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/), `w3wp.exe`, and another for PowerShell started by it. A web server has little reason to start a shell or a discovery tool, so deploy a rule for this parent and child pair early.

These pages treat Sigma as a tool. [Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) run Sigma rules straight over EVTX files during an investigation. Elastic and Splunk publish large rule libraries in their own languages, in [Elastic's detection-rules](https://github.com/elastic/detection-rules) and [Splunk Security Content](https://github.com/splunk/security_content).

## Your first rule

<StudioCta title="Follow along in the Studio" command="uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk rules/">Open the Studio next to this page and paste each rule in as you go. It converts with the same pySigma backends as the examples here.</StudioCta>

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

### logsource

The rule only names the log. Where that log lives is a fact about your SIEM, so your [pipeline](/docs/pipelines) supplies it, whether that's an index in Splunk, a data stream in Elastic, a table in your data lake or the `AWSCloudTrail` table in Sentinel. [Log sources](/docs/sources#cloud-audit-logs) shows the pipeline for each.

> [!WARNING] Use a standard log source
> A custom name such as `service: aws_logs` converts without an error, but the pipelines can't find it, so the query searches every log or none.

### Selections and modifiers

Keys in one map must all match, and the items of a list match if any one does. A dot reaches into a nested field, so `userIdentity.type` reads `type` inside `userIdentity`, as CloudTrail writes it. Without a modifier the field must equal the value, ignoring case. A modifier after `|` changes the comparison.

| Modifier | Matches | Example |
|---|---|---|
| `contains` | The value anywhere in the field | `userAgent\|contains: 'kali'` |
| `startswith`, `endswith` | The value at the start or end | `userIdentity.arn\|endswith: ':root'` |
| `all` | Every value in the list, instead of any one | `requestParameters\|contains\|all: [...]` |
| `re` | A regular expression | `eventName\|re: '^(Get\|List)'` |
| `cidr` | An IPv4 or IPv6 range | `sourceIPAddress\|cidr: 10.0.0.0/8` |
| `exists` | The presence of a field, whatever its value | `errorCode\|exists: true` |

The [full list](https://sigmahq.io/docs/basics/modifiers.html) has a dozen more, including `cased` for a case-sensitive match. Some backends compare case-sensitively even without it, as the [language quirks](/docs/pipelines#language-quirks) show.

### condition and metadata

The condition combines selections with `and`, `or` and `not`, and `1 of selection_*` refers to several by prefix. Give every rule a fresh UUID in `id`. Filters, tuning notes and tickets all refer to that `id`, so keep it fixed for the rule's whole life. Keep `high` and `critical` in `level` for the alerts that should wake someone up at night.

Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) asks for nine sections per detection, and most fit inside the rule. The goal goes in `description`, the categorization in `tags`, known benign causes in `falsepositives` and validation in test events. Blind spots and response steps have no field, so keep them in a markdown file next to the rule, where the analyst who gets paged can find them.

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

A real detonation proves the field names. In a sandbox account, `stratus detonate aws.persistence.iam-backdoor-user --cleanup` creates an IAM user and its access key, then removes both. Stratus puts a per-run correlation ID in the User-Agent of every AWS call, so you can find your run's `CreateAccessKey` in CloudTrail by `userAgent` and paste it into the test events with the nesting your SIEM stores in its index. Rules on `requestParameters` usually break on that nesting.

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
> `userIdentity.arn|contains: 'KeyRotation'` also passes a role an attacker names `NotKeyRotation`. Match from the start of the ARN, account ID included, and see [Choosing the key](/docs/principles/behaviour#choosing-the-key) for other fields.

Keep filters in a `filters/` folder next to `rules/`, convert with `--filter filters/`, and the rules stay identical to upstream while your exceptions live in one reviewed place. [Filter files](/docs/pipelines/filters) covers how they match rules and when an exception belongs in a pipeline instead.

## Rules that stay silent

A silent rule raises no error. On a dashboard it looks the same as a quiet network, and you can miss it for months. When a rule passes its test events and finds nothing in production, look for one of these causes.

| Symptom | Usual cause | Mostly in |
|---|---|---|
| Matches in the docs, not in the SIEM | The field names differ. Your SIEM has `aws.cloudtrail.user_identity.type`, the rule says `userIdentity.type`. Add a [pipeline](/docs/pipelines). | <SiemIcons ids="splunk,esql,kusto,loki" note="Every SIEM: each stores the same event under its own field names" /> |
| Matches some hosts only | Windows writes the command line into event 4688 only when a [policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) turns it on, and it is off by default. | <SiemIcons ids="splunk,esql,kusto" note="SIEMs that read the Windows Security log. Defender records command lines with its own sensor." /> |
| Fired last week, silent now | Events arrive later than the search looks back. See [late events](/docs/principles/source-health#late-events) and Elastic's [look-back guidance](https://www.elastic.co/docs/troubleshoot/security/detection-rules). | <SiemIcons ids="splunk,esql,kusto" note="Scheduled searches that filter on event time: Splunk, Elastic and Sentinel" /> |
| Matches nothing on exact values | The backend compares case-sensitively: Lucene on `keyword` fields, SQLite `LIKE` on non-ASCII letters. See [Elastic](/docs/elastic). | <SiemIcons ids="esql,sqlite" note="Elastic Lucene keyword fields and SQLite LIKE on non-ASCII text" /> |

The quickest check is to upload a sample of your own events in the [Studio](/), which lists the rule fields your data doesn't have.

## sigma-cli on your machine

sigma-cli runs from [uv](https://docs.astral.sh/uv/) with no install step. Name the backend for your SIEM with `--with`, and pin its version so the query in review is the query you deploy.

```bash
# Is every rule valid?
uvx --from sigma-cli sigma check rules/

# Splunk, with the Windows field names and your filters
uvx --from sigma-cli --with pysigma-backend-splunk==3.2.0 \
  sigma convert -t splunk -p splunk_windows --filter filters/ rules/

# Microsoft Defender advanced hunting
uvx --from sigma-cli --with pysigma-backend-kusto==1.0.1 \
  sigma convert -t kusto -p microsoft_xdr rules/
```

Run one backend per command. The Splunk 3.2.0 and Kusto 1.0.1 backends need different major versions of pySigma, so uv refuses to install them together. `sigma list pipelines splunk` shows a backend's built-in pipelines.

Keep rules in Git from the first one. A repository with `rules/`, `filters/`, `pipelines/` and the test events is all [Testing in CI](/docs/ci) needs to run them on every pull request. That page has a working example repository to copy.

## Reading order

1. [Pipelines](/docs/pipelines) and [Filter files](/docs/pipelines/filters): map fields to your schema, and keep exclusions out of rules.
2. Your SIEM's guide, and the [language quirks](/docs/pipelines#language-quirks) of its query language.
3. [Operating model](/docs/operating-model), before you plan the first 90 days of a programme.
4. [Rule packs](/docs/packs) and [Testing in CI](/docs/ci), before you import anything from SigmaHQ.
5. A technique from Digging deeper whenever an incident or a threat report asks for one. The [home page](/docs) lists every page.

## References

- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [Sigma conditions](https://sigmahq.io/docs/basics/conditions.html)
- [Sigma log sources](https://sigmahq.io/docs/basics/log-sources.html)
- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
- [SigmaHQ: AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml)
- [AWS: AWS account root user](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html)
- [AWS: Tasks that require root user credentials](https://docs.aws.amazon.com/accounts/latest/reference/root-user-tasks.html)
- [AWS: CloudTrail sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [Stratus Red Team: Usage](https://github.com/DataDog/stratus-red-team/blob/main/docs/user-guide/usage.md)
- [Stratus Red Team: Create an access key on an IAM user](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.persistence.iam-backdoor-user.md)
- [Microsoft: Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- [Elastic: Troubleshoot detection rules](https://www.elastic.co/docs/troubleshoot/security/detection-rules)
