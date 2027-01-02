---
icon: database
title: Log cost and detection value
description: Measure what each log costs and which rules read it, then choose per event whether to index, filter, summarise, archive or drop it.
---

> [!TIP] Page summary
> - Measure volume per event, as one event ID can outweigh the rest of its channel.
> - Count the rules that read an event, then ask who needs it in an investigation and how long you must keep it.
> - Filter by naming what to drop. A filter on a broad property takes events your rules read with it.
> - Keep a copy in a bucket before you stop indexing a source.

If the Windows Security log accounts for much of your indexing bill, it can be hard to tell which events you can afford to lose. Start with individual event IDs.

Take event 5156, which records a permitted network connection. Three SigmaHQ rules read it, and [Microsoft expects](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection) a high volume of these events. Event 5145 comes from the same log but records access to a shared file and feeds 17 rules.

Follow each event through the diagram separately. Even if you can do without an event for detection, an investigator may still need to search it later.

<Flow title="Choosing where an event goes" :steps="[
  { label: 'Event ID or type', kind: 'event', sub: 'with its daily volume' },
  { label: 'Read by a rule?', kind: 'decision', sub: 'yes: index it, minus named noise', accent: true },
  { label: 'Used to investigate?', kind: 'decision', sub: 'yes: searchable archive', via: 'no rule' },
  { label: 'Must be kept?', kind: 'decision', sub: 'yes: bucket, no: drop it', via: 'no use' },
]" />

## Volume per event

To decide where a change would save the most, start with the daily volume for each sourcetype or table. In Splunk, the first search gives you that figure and the second breaks down the Security log by event ID. The queries use each vendor's documented fields and haven't been run on a live SIEM.

```spl [Splunk: licence use per sourcetype]
index=_internal source=*license_usage.log* type=Usage earliest=-7d@d latest=@d
| stats sum(b) AS bytes BY idx, st
| eval gb_per_day=round(bytes/7/1024/1024/1024, 2)
| sort - gb_per_day
```

```spl [Splunk: size per Security event]
index=windows source="XmlWinEventLog:Security" earliest=-1d@d latest=@d
| eval bytes=len(_raw)
| stats count sum(bytes) AS bytes BY EventCode
| eventstats sum(bytes) AS total
| eval share=round(100*bytes/total, 1)
| sort - bytes
```

```kusto [Sentinel: billed size per Security event]
SecurityEvent
| where TimeGenerated between (startofday(ago(1d)) .. startofday(now()))
| where _IsBillable == true
| summarize Events = count(), GB = sum(_BilledSize) / 1e9 by EventID
| sort by GB desc
```

```esql [Elastic: events per Security event ID]
FROM logs-system.security-*
| WHERE @timestamp >= NOW() - 1 day
| STATS events = COUNT(*) BY event.code
| SORT events DESC
```

Check the units before you compare the results. Splunk's `len(_raw)` counts characters, which is usually close enough to rank events by size. ES|QL counts events. If you need the size of an Elastic data stream, use [`GET _data_stream/_stats`](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-indices-data-streams-stats-1).

Choose a typical weekday. If you happen to measure during a patch night, the event at the top of the list may be one you rarely see the rest of the month.

## Rules per event

SigmaHQ's `rules/` folder held 3,163 rules on 22 December 2026, and 146 of them read the Security log. The count below is how many of those 146 name each event ID.

| Event | Rules | Decision to start from | What it costs you |
| --- | --- | --- | --- |
| 5145, access to a shared file | 17 | Index it, and [keep only `IPC$`](/docs/deeper/coercion) if the volume hurts | Nine of the 17, such as the rule on startup scripts added to a group policy |
| 4624, logon | 14 | Index it | |
| 4656, handle requested | 12 | Index it, and trim the [audit entries on objects](/docs/sources/active-directory#audit-entries-on-objects) that produce it | Access to objects you stop auditing |
| 5156, permitted connection | 3 | Drop it where an endpoint detection and response (EDR) sensor or Sysmon event 3 records the same connection | Three rules, unless you port them to `network_connection` |
| 4634, logoff | 1 | Searchable archive | Session length takes a slower search |
| 4658, handle closed | 1 | Drop it | The [SDelete rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_sdelete_potential_secure_deletion.yml) |
| 5158, bind to a local port | 0 | Drop it | Which process held a port, for hosts with no EDR sensor |
| 4688, process creation | 0 | Index it | 1,193 rules, as the text below shows |

Look closely at 4688. None of the Security rules name it directly, yet 1,193 rules use the `process_creation` category, which a pipeline can map to 4688. Run the script below on your own rule folder to see both categories and event IDs.

```python [scripts/rules_per_event.py]
import collections, pathlib, sys, yaml

def values(node, key=None):
    if isinstance(node, dict):
        for name, child in node.items():
            yield from values(child, name)
    elif isinstance(node, list):
        for child in node:
            yield from values(child, key)
    else:
        yield key, node

counts = collections.Counter()
for path in pathlib.Path(sys.argv[1]).rglob("*.yml"):
    for rule in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        if not rule or "detection" not in rule:
            continue
        source = rule["logsource"]
        log = "/".join(source.get(k) or "" for k in ("product", "category", "service"))
        ids = {str(v) for k, v in values(rule["detection"]) if str(k).split("|")[0] == "EventID"}
        counts.update((log, i) for i in ids or {"any"})

for (log, event), number in counts.most_common():
    print(f"{number:5}  {log}  {event}")
```

A single rule you wrote after an incident may be reason enough to keep an event. Ask the people who work those cases how they use it before you take it out of the index.

## Losses per cut

The right place to cut costs depends on what you still need to do with the events. An archive takes longer to search. If you drop the event at the collector and an investigator asks a month later which connections a particular machine made, you'll need another copy of the original records to answer that question.

| Cut | Saves | Loses | Fits |
| --- | --- | --- | --- |
| Filter at the agent or collector | Ingest, storage and search | The dropped events, for every later question | Noise you can name by field and value |
| Fewer fields per event | Ingest and storage | Rules on the removed field, with no error | Long text no rule reads, such as the `Message` copy of an XML event |
| Summary per hour | Storage and search | Single events and their order | Flow and DNS logs kept for scoping |
| Searchable archive or data lake | Index storage | Live alerts, and quick answers | Logs that only investigations read |
| Bucket only | Nearly all search cost | Any search until you load the files again | Retention rules, and rebuilding an index |
| Audit setting off at the source | Collection, ingest and storage | The event itself, with no copy to go back to | Events you'd drop on each host anyway |

Splunk says that events sent to `nullQueue` [don't count toward indexing volume](https://help.splunk.com/en/data-management/onboard-data-to-splunk-enterprise/forwarding-and-receiving-data/9.4/perform-advanced-configuration/route-and-filter-data). In Sentinel, a [split transformation](https://learn.microsoft.com/en-us/azure/sentinel/transformation-filter-split) sends the rows you choose to the analytics tier and the rest to the data lake tier only. Elastic's [frozen tier](https://github.com/elastic/docs-content/blob/main/manage-data/lifecycle/data-tiers.md) stays searchable, and is slower when it has to fetch data from the snapshot repository.

An hourly summary can still tell you that a host uploaded 40 GB, provided you write a rule that reads the totals. Consider a port rule. If an investigator needs to know which machine connected to a rare port during that hour, a total for the whole host won't tell them which of its connections to look at.

## A filter that breaks a rule

Suppose your team proposes dropping CloudTrail events with `readOnly: true` to reduce the volume reaching your SIEM. Before changing the collector, you can try out the same exclusion as a Sigma filter in the filter tab.

The rule should pick up an IAM user reading a secret with a stolen long-term access key. Before reading on, try to adjust the filter so that you still see that event while excluding the KMS noise.

```sigma live exercise open="filter"
title: IAM user reads a secret
id: b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: secretsmanager.amazonaws.com
    eventName: GetSecretValue
    userIdentity.type: IAMUser
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A stolen access key reads a database password", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "KMS decrypts the secret for the same call", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "secretsmanager.amazonaws.com"},
  {"_expect": false, "_note": "A web service reads its own password through its role", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "AssumedRole"}, "sourceIPAddress": "198.51.100.20"}
]
```
```yaml filter focus="9-10"
title: CloudTrail events dropped before the SIEM
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93 # IAM user reads a secret
  selection:
    readOnly: true
  condition: not selection
```

## Dropping by name

> [!SUCCESS]- Show the answer
> `GetSecretValue` is a [read-only event](https://aws.amazon.com/blogs/compute/introducing-support-for-read-only-management-events-in-amazon-eventbridge/), so the filter removes the attack along with the noise. Name the calls that make up the volume: AWS says `Encrypt`, `Decrypt` and `GenerateDataKey` are [more than 99% of KMS events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html).
>
> The narrow filter also keeps the reads that discovery rules need, such as `GetCallerIdentity` and `ListBuckets`.

```sigma live open="filter"
title: IAM user reads a secret
id: b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: secretsmanager.amazonaws.com
    eventName: GetSecretValue
    userIdentity.type: IAMUser
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A stolen access key reads a database password", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "KMS decrypts the secret for the same call", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "secretsmanager.amazonaws.com"},
  {"_expect": false, "_note": "A web service reads its own password through its role", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "AssumedRole"}, "sourceIPAddress": "198.51.100.20"}
]
```
```yaml filter focus="9-13"
title: CloudTrail events dropped before the SIEM
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93 # IAM user reads a secret
  selection:
    eventSource: kms.amazonaws.com
    eventName:
      - Encrypt
      - Decrypt
      - GenerateDataKey
  condition: not selection
```

Apply the filter on the way to the SIEM and leave the trail intact. If you select "Exclude AWS KMS events" on the trail itself, you also lose `ScheduleKeyDeletion` and `DisableKey` from the bucket. Even with the narrower filter, you'll need to search the bucket to find out who decrypted what.

## Filters at the collector

Back in the Windows Security log, none of the SigmaHQ rules in the table read event 5158. If your own review shows you can do without it, the settings below let you drop that event before indexing.

```ini [Splunk: inputs.conf, with renderXml = true]
[WinEventLog://Security]
renderXml = true
blacklist1 = $XmlRegex="<EventID>5158<\/EventID>"
```

```kusto [Sentinel: ingestion-time transformation on SecurityEvent]
source
| where EventID != 5158
```

```text [Elastic Agent: Event ID setting of the Security channel]
-5158
```

Put the filter in the repository next to the rules, with the person who approved it and the reason. Then test it by triggering one event it should drop and one it should keep, as a pattern with a typo drops nothing and reports nothing.

> [!WARNING] A new rule can need a dropped event
> Run the count again when you [upgrade a rule pack](/docs/detection-as-code/rule-packs). A rule for an event that stopped arriving in March converts, deploys and stays silent.

## Cost of the searches

Where you pay for compute or bytes scanned, a rule's schedule matters as much as its text. A search every 5 minutes with a 60-minute look-back reads each event 12 times.

| Habit | Cheaper form | What it gives up |
| --- | --- | --- |
| A look-back far longer than the delay | Interval plus the [measured delay](/docs/time#late-events) | Events later than that |
| Raw Splunk searches for process rules | [`tstats` over an accelerated data model](/docs/splunk#data-models-and-tstats) | Fields outside the model, and the storage the summaries take |
| Lake queries with no date | A range on the [partition column](/docs/datalake) | Nothing |
| Label filters after the parser in Loki | [Stream labels and line filters](/docs/loki) first | Nothing |
| `\|re: '.*certutil.*'` | `\|contains: 'certutil'` | Nothing, for a plain word |
| Low-severity rules every 5 minutes | Once an hour | Up to an hour of delay on alerts that don't page |

## Before you switch a source off

Before you stop collecting a whole source, make sure you can recover the events you still need and identify which detections will lose coverage.

1. Convert your rules and list those that read the event. [Sentinel's version](/docs/sentinel#two-data-stores) counts event IDs in the output.
2. Send the source to a [bucket with a retention period](/docs/coverage/telemetry#keep-the-original) first, and load one day back to prove that you can.
3. Mark the affected techniques as Missing in the [coverage report](/docs/coverage/effectiveness), so the saving and the gap are read together.
4. Update the source's [baseline](/docs/data-quality/validation#a-baseline-per-source), or the volume check raises an alert about your own change.

## References

- [AWS: Logging management events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html)
- [AWS: Read-only management events in EventBridge](https://aws.amazon.com/blogs/compute/introducing-support-for-read-only-management-events-in-amazon-eventbridge/)
- [Elastic: Data tiers](https://github.com/elastic/docs-content/blob/main/manage-data/lifecycle/data-tiers.md)
- [Elastic: Data stream stats API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-indices-data-streams-stats-1)
- [Microsoft: Analyze usage in a Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/analyze-usage)
- [Microsoft: Audit Filtering Platform Connection](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection)
- [Microsoft: Log retention plans in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/log-plans)
- [Microsoft: Split and filter transformations in Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/transformation-filter-split)
- [Splunk: Monitor Windows event log data](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-windows-data/monitor-windows-event-log-data-with-splunk-enterprise)
- [Splunk: Route and filter data](https://help.splunk.com/en/data-management/onboard-data-to-splunk-enterprise/forwarding-and-receiving-data/9.4/perform-advanced-configuration/route-and-filter-data)
