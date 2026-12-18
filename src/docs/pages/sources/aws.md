---
icon: cloud
title: AWS root login, everywhere
description: One CloudTrail rule converted for four SIEMs, then taken as far as each platform allows, from Splunk webhooks to Elastic new-terms rules and Sentinel entity mapping.
badges: ["aws / cloudtrail"]
---

The root user of an AWS account can do anything, including closing the account, and IAM policies cannot restrict it. AWS recommends locking the root credentials away and using them only for the handful of tasks that require them, so an interactive root login is rare in a well-run account. When one happens, someone should know within minutes, whether it was a planned billing change or an attacker who found the password.

CloudTrail records every console sign-in as a `ConsoleLogin` event from `signin.amazonaws.com`, and it marks root sessions with `userIdentity.type: Root`. That makes the detection simple to write. The interesting part is that each SIEM stores CloudTrail differently, and each one offers something extra once the basic rule works.

## The rule, converted for four SIEMs

```sigma live targets="splunk,esql,kusto,loki" focus="5-9"
title: AWS root console login
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: signin.amazonaws.com
    eventName: ConsoleLogin
    userIdentity.type: Root
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "root", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "IAM user", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.10", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "root, API call", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23"}
]
```
```yaml pipeline target="splunk" focus="4-7"
name: CloudTrail in Splunk
priority: 100
transformations:
  - id: cloudtrail_sourcetype
    type: add_condition
    conditions:
      sourcetype: aws:cloudtrail
    rule_conditions:
      - type: logsource
        product: aws
        service: cloudtrail
```
```yaml pipeline target="esql" focus="7-9,13-14"
name: CloudTrail in Elastic
priority: 100
transformations:
  - id: cloudtrail_ecs
    type: field_name_mapping
    mapping:
      eventSource: event.provider
      eventName: event.action
      userIdentity.type: aws.cloudtrail.user_identity.type
postprocessing:
  - id: cloudtrail_data_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-aws.cloudtrail-*'
```
```yaml pipeline target="kusto" focus="7-9,14-15"
name: CloudTrail in Sentinel
priority: 100
transformations:
  - id: cloudtrail_columns
    type: field_name_mapping
    mapping:
      eventSource: EventSource
      eventName: EventName
      userIdentity.type: UserIdentityType
postprocessing:
  - id: cloudtrail_table
    type: simple_template
    template: |-
      AWSCloudTrail
      | where {query}
```
```yaml pipeline target="loki" focus="7,11"
name: CloudTrail in Loki
priority: 100
transformations:
  - id: cloudtrail_stream
    type: set_custom_attribute
    attribute: logsource_loki_selection
    value: '{job="aws/cloudtrail"}'
  - id: cloudtrail_json
    type: set_custom_attribute
    attribute: loki_parser
    value: json
```

Switch the target to see how differently the four platforms name the same three fields. Splunk's AWS add-on keeps CloudTrail's own JSON names and only needs the sourcetype. Elastic's AWS integration renames them to ECS, so `eventName` becomes `event.action`, and no built-in Sigma pipeline knows that mapping. Sentinel stores CloudTrail in the `AWSCloudTrail` table with its own column names. Loki keeps the raw JSON, so the pipeline only has to choose the stream and the parser.

The third test event is root activity too, but through the API rather than the console. This rule ignores it on purpose. SigmaHQ's [AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml) rule covers any root activity, and [Console Login Without MFA](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_success_without_mfa.yml) covers the riskier case of a login with no second factor. Running all three gives the analyst a clear signal for each situation.

> [!NOTE] Management events are on, data events are not
> A CloudTrail trail records management events, including console sign-ins, by default. Data events such as S3 object reads cost extra and must be enabled per trail, so rules that depend on them find nothing until someone turns them on.

## Splunk: a scheduled search that calls a webhook

A converted query is only half of a detection in Splunk. It still has to run on a schedule, survive late events, avoid paging the team twice for the same login and tell someone. All of that lives in `savedsearches.conf`, which is where Splunk stores every saved search and alert, and the pySigma Splunk backend can write that file directly with its `savedsearches` output format.

```ini [savedsearches.conf]
[AWS root console login]
search = sourcetype=aws:cloudtrail eventSource="signin.amazonaws.com" eventName="ConsoleLogin" userIdentity.type="Root" \
| stats count min(_time) as first_seen by sourceIPAddress, recipientAccountId
enableSched = 1
cron_schedule = */5 * * * *
dispatch.earliest_time = -24h
dispatch.latest_time = now
dispatch.index_earliest = -5m@m
dispatch.index_latest = @m
counttype = number of events
relation = greater than
quantity = 0
alert.track = 1
alert.suppress = 1
alert.suppress.fields = sourceIPAddress
alert.suppress.period = 1h
action.webhook = 1
action.webhook.param.url = https://hooks.example.com/soc/aws-root
```

Each block of settings solves a separate problem. The `dispatch.index_*` pair searches by arrival time, so CloudTrail files that reach Splunk late are still checked, which the [Late events](/docs/splunk/late-events) page explains in detail. The `alert.suppress` settings throttle repeats from the same IP for an hour, because one person clicking through the console produces several sign-in events. The `action.webhook` settings post the result to a URL, which can be a SOAR playbook, a chat bridge or an on-call tool.

In Enterprise Security the same search usually becomes a risk rule instead of a direct alert. [Risk-based alerting](https://github.com/splunk/rba) adds a risk score to the user and the source IP, and a separate rule raises a notable event when the total crosses a threshold. A root login then adds to the picture alongside other activity from the same address, instead of paging on its own.

## Elastic: thresholds and first-seen values

Elastic Security runs detection rules inside Kibana, and its rule types go beyond "run this query". Elastic's own [prebuilt rules](https://github.com/elastic/detection-rules/tree/main/rules/integrations/aws) for AWS show two of them well, and both are worth copying for any account that matters.

The first is a threshold with a cardinality condition. Elastic's root password spraying rule counts failed root logins per source IP, and fires when one IP fails against two or more accounts within the hour. A single typo produces one failure on one account, while a password spray across an organisation's accounts produces many.

```toml [threshold with cardinality]
type = "threshold"
query = '''
data_stream.dataset:aws.cloudtrail and event.provider:signin.amazonaws.com and
event.action:ConsoleLogin and aws.cloudtrail.user_identity.type:Root and event.outcome:failure
'''

[rule.threshold]
field = ["source.ip"]
value = 1

[[rule.threshold.cardinality]]
field = "cloud.account.id"
value = 2
```

The second is a `new_terms` rule, which fires the first time a combination of values appears within a history window. Elastic uses it to alert when a user calls `sts:AssumeRoot` against a member account for the first time in seven days. The example below adds the suppression block from another of Elastic's `new_terms` rules, which holds back repeats for a few hours once the rule has fired.

```toml [new_terms with suppression]
type = "new_terms"
query = 'event.provider: "sts.amazonaws.com" and event.action: "AssumeRoot"'

[rule.new_terms]
field = "new_terms_fields"
value = ["aws.cloudtrail.user_identity.arn", "aws.cloudtrail.resources.account_id"]

[[rule.new_terms.history_window_start]]
field = "history_window_start"
value = "now-7d"

[rule.alert_suppression]
group_by = ["cloud.account.id", "user.name", "event.action"]
duration = { value = 8, unit = "h" }
missing_fields_strategy = "doNotSuppress"
```

Sigma describes the matching logic and leaves the rule type to you. Convert the query with `esql` or `lucene`, then wrap it in the rule type that fits: a plain query for "any root login", a threshold for spraying, or `new_terms` for "a source we have not seen before".

## Sentinel: entities and a readable alert title

Microsoft Sentinel turns query results into incidents, and an incident is only as useful as the entities attached to it. Entity mapping tells Sentinel which columns hold the account and the IP, so it can link the alert to other incidents involving the same address and show them on the investigation graph. Sentinel's own [AWS console login rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/AWS_ConsoleLogonWithoutMFA.yaml) uses the same entity mapping and alert title settings, and they fit the root rule just as well.

```yaml [analytics rule]
kind: NRT
query: |
  AWSCloudTrail
  | where EventSource =~ "signin.amazonaws.com" and EventName =~ "ConsoleLogin" and UserIdentityType =~ "Root"
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: CloudAppAccountId
        columnName: RecipientAccountId
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: SourceIpAddress
alertDetailsOverride:
  alertDisplayNameFormat: 'AWS root console login from {{SourceIpAddress}}'
```

`kind: NRT` makes it a near-real-time rule, which runs about once a minute instead of on a schedule, and suits a rare, high-value event like this one. The `alertDisplayNameFormat` puts the source IP in the incident title, so the analyst sees where the login came from before opening anything.

## Loki: alert in the ruler, and alert on silence

Loki evaluates alerts with its ruler, which accepts Prometheus-style rule files with LogQL as the expression. The Sigma backend's `ruler` output writes these files, and the parameterised `json` parser extracts only the fields the rule needs.

```yaml [loki ruler]
groups:
  - name: aws_cloudtrail
    rules:
      - alert: AWSRootConsoleLogin
        expr: |
          sum by (sourceIPAddress) (
            count_over_time({job="aws/cloudtrail"} |= "ConsoleLogin"
              | json eventName="eventName", userType="userIdentity.type", sourceIPAddress="sourceIPAddress"
              | eventName="ConsoleLogin" and userType="Root" [5m])
          ) > 0
        labels:
          severity: high
      - alert: CloudTrailSilent
        expr: absent_over_time({job="aws/cloudtrail"}[15m])
        labels:
          severity: medium
```

The second rule covers a gap that every log-based detection shares. If CloudTrail stops arriving, because a trail was deleted or a collector failed, the root login rule finds nothing and stays quiet. `absent_over_time` alerts when the stream goes silent, which turns a missing log source into an incident rather than a blind spot.

## References

- [AWS: Root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)
- [SigmaHQ: AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml)
- [Elastic: AWS Management Console Root Login](https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/initial_access_console_login_root.toml)
- [Splunk: savedsearches.conf](https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf)
- [Splunk RBA community](https://github.com/splunk/rba)
- [Microsoft Sentinel: Map data fields to entities](https://learn.microsoft.com/en-us/azure/sentinel/map-data-fields-to-entities)
- [Grafana Loki: Alerting and recording rules](https://grafana.com/docs/loki/latest/alert/)
- [pySigma Loki backend](https://github.com/grafana/pySigma-backend-loki)
