---
icon: rule
title: Thresholds and aggregation
description: Pick what a rule counts, which field it groups by and the number it alerts on, with event counts, distinct values, volume and ratios.
---

A service downloading small files all day can make more requests to S3 than someone copying out a large amount of data in a few minutes. If the service keeps triggering your rule, raising the threshold may quieten the alerts while making the copy even harder to spot.

Before choosing a number, decide what you want to measure and which events belong together. The table shows how the choice of measure affects what the rule can miss. We'll try those choices against sample events and use the results to set a threshold.

| Question | Count | Sigma type | Miscounts when |
| --- | --- | --- | --- |
| How many times? | Events | `event_count` | One retry loop outweighs an attack |
| How many different things? | Distinct values | `value_count` | The attacker reuses one target, as in [password guessing](/docs/deeper/spraying) |
| How much? | Sum of a number | `value_sum` | The field is missing or arrives as text |
| What share? | Failures divided by attempts | None, [write it natively](#ratios-and-small-samples) | An entity has three events in total |

<Cards>
<Card href="/docs/correlation">Time windows, sequences and which backends convert each type.</Card>
</Cards>

## Volume and the group field

The rule below should pick up someone copying data out of S3. It counts `GetObject` calls for each caller in CloudTrail [data events](/docs/sources/aws). Before reading on, try adjusting the count and the grouping until all three runs give the expected result. Look for the size of each download in `additionalEventData.bytesTransferredOut`.

```sigma live exercise focus="13-23"
title: S3 object read
id: 5d0a7c3e-91b4-4f62-a8d7-3e6b20c1f945
name: s3_object_read
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: GetObject
  condition: selection
level: informational
---
title: Bulk download from S3
id: b7e2f810-4c6d-4a35-9f08-d1a5c3728e64
correlation:
  type: event_count
  rules: [s3_object_read]
  group-by: [userIdentity.arn]
  timespan: 1h
  condition:
    gte: 500
level: high
```

```json replay
[
  {"note": "The config sync reads 600 small files", "alert": false, "every": "5s", "events": [
    {"_times": 600, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/config-sync/nightly", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/config-sync"}}}, "requestParameters": {"bucketName": "contoso-config", "key": "app-{n}.json"}, "additionalEventData": {"bytesTransferredOut": 40960}}
  ]},
  {"note": "A stolen role copies twelve 1 GB database dumps", "alert": true, "every": "4m", "events": [
    {"_times": 12, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "dump-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]},
  {"note": "The same theft, with a new session name every three files", "alert": true, "every": "4m", "events": [
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-1", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part1-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-2", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part2-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-3", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part3-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-4", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part4-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]}
]
```

> [!SUCCESS]- Show the answer
> Sum the bytes with `value_sum`. Calls say little about how much data left, as the config sync makes 600 of them for 23 MB and the theft needs 12 for 12 GB.
>
> `userIdentity.arn` ends in the session name, which the caller picks when assuming a role. In the third run the attacker starts a new session every three files, and each session stays under the limit. The role behind the sessions, `sessionIssuer.arn`, is the same in all four.

```sigma live focus="13-24"
title: S3 object read
id: 5d0a7c3e-91b4-4f62-a8d7-3e6b20c1f945
name: s3_object_read
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: GetObject
  condition: selection
level: informational
---
title: Bulk download from S3
id: b7e2f810-4c6d-4a35-9f08-d1a5c3728e64
correlation:
  type: value_sum
  rules: [s3_object_read]
  group-by: [userIdentity.sessionContext.sessionIssuer.arn]
  timespan: 1h
  condition:
    field: additionalEventData.bytesTransferredOut
    gte: 5368709120
level: high
```

```json replay
[
  {"note": "The config sync reads 600 small files", "alert": false, "every": "5s", "events": [
    {"_times": 600, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/config-sync/nightly", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/config-sync"}}}, "requestParameters": {"bucketName": "contoso-config", "key": "app-{n}.json"}, "additionalEventData": {"bytesTransferredOut": 40960}}
  ]},
  {"note": "A stolen role copies twelve 1 GB database dumps", "alert": true, "every": "4m", "events": [
    {"_times": 12, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "dump-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]},
  {"note": "The same theft, with a new session name every three files", "alert": true, "every": "4m", "events": [
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-1", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part1-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-2", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part2-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-3", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part3-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-4", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part4-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]}
]
```

Check what happens when the caller is an IAM user. There's no `sessionIssuer` to group by, so the queries below fall back to `userIdentity.arn`. Without that fallback, Splunk's `stats` drops events with an empty grouping field, while KQL and ES|QL can put unrelated callers in the same group.

### Volume in Splunk and Sentinel

Neither the Splunk nor the Kusto backend converts `value_sum`. Convert the base rule and add the counting by hand:

```spl [Splunk]
index=aws sourcetype=aws:cloudtrail eventSource="s3.amazonaws.com" eventName="GetObject"
| eval caller=coalesce('userIdentity.sessionContext.sessionIssuer.arn', 'userIdentity.arn')
| bin _time span=1h
| stats sum(additionalEventData.bytesTransferredOut) AS bytes BY _time caller
| where bytes >= 5368709120
```

```kql [Sentinel]
AWSCloudTrail
| where EventSource == "s3.amazonaws.com" and EventName == "GetObject"
| extend bytes = tolong(parse_json(AdditionalEventData).bytesTransferredOut)
| extend caller = iff(isnotempty(SessionIssuerArn), SessionIssuerArn, UserIdentityArn)
| summarize bytes = sum(bytes) by bin(TimeGenerated, 1h), caller
| where bytes >= 5368709120
```

## Ratios and small samples

A count of failed AWS calls can put a busy service with one broken permission at the top of your results. Someone trying to discover what a stolen key allows may make far fewer calls, yet get `AccessDenied` on most of them. In that case it's the proportion of failures that helps you distinguish the two callers.

| Caller | Calls in an hour | Denied | Share |
| --- | --- | --- | --- |
| `role/orders-api` | 41,200 | 410 | 1% |
| `user/ci-legacy`, stolen key | 190 | 152 | 80% |
| `role/report-lambda` | 3 | 3 | 100% |

You'll need a native query for the proportion of denied calls because Sigma has no ratio type. Look at the minimum value for `total` in the query. Without that lower bound, a Lambda function whose first and only call failed would rank at 100%.

```spl [Splunk]
index=aws sourcetype=aws:cloudtrail
| eval caller=coalesce('userIdentity.sessionContext.sessionIssuer.arn', 'userIdentity.arn')
| bin _time span=1h
| stats count AS total count(eval(match(errorCode, "AccessDenied|UnauthorizedOperation"))) AS denied BY _time caller
| where total >= 50 AND denied / total >= 0.5
```

```kql [Sentinel]
AWSCloudTrail
| extend caller = iff(isnotempty(SessionIssuerArn), SessionIssuerArn, UserIdentityArn)
| summarize total = count(), denied = countif(ErrorCode has_any ("AccessDenied", "AccessDeniedException", "Client.UnauthorizedOperation")) by bin(TimeGenerated, 1h), caller
| where total >= 50 and 1.0 * denied / total >= 0.5
```

KQL divides two whole numbers into a whole number, so without the `1.0 *` a share of 0.8 becomes 0 and the rule stays silent.

## Setting the number

To decide what counts as a large download for your callers, go back to the S3 example. The search below calculates the same hourly sums over 30 days so you can compare each caller's usual volume with the proposed limit.

```spl
index=aws sourcetype=aws:cloudtrail eventSource="s3.amazonaws.com" eventName="GetObject" earliest=-30d
| eval caller=coalesce('userIdentity.sessionContext.sessionIssuer.arn', 'userIdentity.arn')
| bin _time span=1h
| stats sum(additionalEventData.bytesTransferredOut) AS bytes BY _time caller
| stats count AS active_hours perc50(bytes) AS p50 perc99(bytes) AS p99 max(bytes) AS max BY caller
| sort - max
```

An hour with no downloads contributes no row, so the percentiles describe active hours only. Check `active_hours` before relying on the result. Four active hours in a month give you too little evidence to estimate a caller's p99.

| Shape of the result | Setting |
| --- | --- |
| Every caller peaks far below the data you'd mind losing | One limit for all, above the highest peak |
| One or two callers, such as a backup role, dwarf the rest | [Filter](/docs/filtering) them out by role, and give each a rule with its own limit |
| Peaks spread evenly over every size | A fixed limit won't separate them, so compare each caller with its own history, as in [baselining](/docs/baselining) |

Look beyond the busiest hour. If someone copies 4 GB every hour and you only check whether the total in any one hour crosses the threshold, they could transfer 96 GB in a day without raising an alert. To catch that pattern too, run a second copy of the rule with a 24-hour `timespan` and a limit of about 20 GB.

## Approximate distinct counts

A distinct-count threshold in the thousands can alert a little early or late, because several engines estimate once a group gets large. A rerun can give a different answer. A threshold of 10 accounts isn't affected.

| Engine | Function | Exact up to |
| --- | --- | --- |
| Splunk | `dc()` | Any size. `estdc()` is the estimate |
| KQL | `dcount()` | 1,000 values at the default accuracy, then about 0.8% error |
| ES\|QL | `COUNT_DISTINCT()` | Close to exact up to 3,000 values, a limit you can raise to 40,000 |
| ClickHouse | `uniqExact()` | Any size, and the Sigma backend uses it |

## References

- [Sigma: Correlation rules](https://sigmahq.io/docs/meta/correlations.html)
- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [AWS: CloudTrail log entries for Amazon S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html)
- [Microsoft: dcount() aggregation function](https://learn.microsoft.com/en-us/kusto/query/dcount-aggfunction)
- [Elastic: ES|QL COUNT_DISTINCT](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/count_distinct)
