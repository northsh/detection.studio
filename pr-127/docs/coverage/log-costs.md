# Log cost and detection value

> Measure what each log costs and which rules read it, then choose per event whether to index, filter, summarise, archive or drop it.

Source: https://detection.studio/docs/coverage/log-costs

> [!TIP] Page summary
> - Measure volume per event, as one event ID can outweigh the rest of its channel.
> - Count the rules that read an event, then ask who needs it in an investigation and how long you must keep it.
> - Filter by naming what to drop. A filter on a broad property takes events your rules read with it.
> - Keep a copy in a bucket before you stop indexing a source.

Before you cut the cost of indexing the Windows Security log, compare two events from that log. Event 5156 records a permitted network connection. Three SigmaHQ rules read it, and [Microsoft expects](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection) a high volume of these events. Event 5145 records access to a shared file and feeds 17 rules. Follow each event separately through the decisions below.

<Flow title="Choosing where an event goes" :steps="[
  { label: 'Event ID or type', kind: 'event', sub: 'with its daily volume' },
  { label: 'Read by a rule?', kind: 'decision', sub: 'yes: index it, minus named noise', accent: true },
  { label: 'Used to investigate?', kind: 'decision', sub: 'yes: searchable archive', via: 'no rule' },
  { label: 'Must be kept?', kind: 'decision', sub: 'yes: bucket, no: drop it', via: 'no use' },
]" />

## Volume per event

Start with the totals. Once you've found an expensive sourcetype or table, use the second search to see which events account for the volume. The queries use each vendor's documented fields and haven't been run on a live SIEM.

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

Splunk's `len(_raw)` counts characters, close enough to rank events. ES|QL counts events and not bytes, so take the size per data stream from [`GET _data_stream/_stats`](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-indices-data-streams-stats-1). Use a normal weekday. A patch night can put a different event on top.

## Rules per event

SigmaHQ's `rules/` folder held 3,163 rules on 22 December 2026, and 146 of them read the Security log. The count below is how many of those 146 name each event ID.

| Event | Rules | Decision to start from | What it costs you |
| --- | --- | --- | --- |
| 5145, access to a shared file | 17 | Index it, and [keep only `IPC$`](https://detection.studio/docs/deeper/coercion) if the volume hurts | Nine of the 17, such as the rule on startup scripts added to a group policy |
| 4624, logon | 14 | Index it | |
| 4656, handle requested | 12 | Index it, and trim the [audit entries on objects](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) that produce it | Access to objects you stop auditing |
| 5156, permitted connection | 3 | Drop it where an endpoint detection and response (EDR) sensor or Sysmon event 3 records the same connection | Three rules, unless you port them to `network_connection` |
| 4634, logoff | 1 | Searchable archive | Session length takes a slower search |
| 4658, handle closed | 1 | Drop it | The [SDelete rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_sdelete_potential_secure_deletion.yml) |
| 5158, bind to a local port | 0 | Drop it | Which process held a port, for hosts with no EDR sensor |
| 4688, process creation | 0 | Index it | 1,193 rules, as the text below shows |

Event 4688 shows the trap in this count. Zero Security rules name it, yet 1,193 rules use the `process_creation` category, which a pipeline can map to 4688. Count categories as well as event IDs, over your own rule folder:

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

Rules you wrote for an incident count for more than their number suggests, and so does an event that starts each investigation. The people who work the cases should agree before an event with a low count leaves the index.

## Losses per cut

| Cut | Saves | Loses | Fits |
| --- | --- | --- | --- |
| Filter at the agent or collector | Ingest, storage and search | The dropped events, for every later question | Noise you can name by field and value |
| Fewer fields per event | Ingest and storage | Rules on the removed field, with no error | Long text no rule reads, such as the `Message` copy of an XML event |
| Summary per hour | Storage and search | Single events and their order | Flow and DNS logs kept for scoping |
| Searchable archive or data lake | Index storage | Live alerts, and quick answers | Logs that only investigations read |
| Bucket only | Nearly all search cost | Any search until you load the files again | Retention rules, and rebuilding an index |
| Audit setting off at the source | Collection, ingest and storage | The event itself, with no copy to go back to | Events you'd drop on each host anyway |

Splunk says that events sent to `nullQueue` [don't count toward indexing volume](https://help.splunk.com/en/data-management/onboard-data-to-splunk-enterprise/forwarding-and-receiving-data/9.4/perform-advanced-configuration/route-and-filter-data). In Sentinel, a [split transformation](https://learn.microsoft.com/en-us/azure/sentinel/transformation-filter-split) sends the rows you choose to the analytics tier and the rest to the data lake tier only. Elastic's [frozen tier](https://github.com/elastic/docs-content/blob/main/manage-data/lifecycle/data-tiers.md) stays searchable, and is slower when it has to fetch data from the snapshot repository.

A summary needs its own rule. Totals per host and hour can still show an upload of 40 GB, and the rule that looked for one connection to a rare port goes quiet.

## A filter that breaks a rule

A team that wants less CloudTrail in its SIEM drops each event with `readOnly: true`. The filter tab holds that drop as a Sigma filter, so you can test it against a rule before it reaches the collector. The rule looks for an IAM user, with a long-term access key, that reads a secret. Before reading on, try to change the filter so it still removes the KMS noise and the stolen key alerts.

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

Drop these on the way into the SIEM and leave the trail alone. "Exclude AWS KMS events" on the trail also removes `ScheduleKeyDeletion` and `DisableKey`, and the bucket then has no copy of either. The narrow filter has a price too. Finding out who decrypted what now means a search of the bucket.

## Filters at the collector

Event 5158 is the easy case from the table, with no SigmaHQ rule reading it. Each platform can drop it before you pay for it.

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
> Run the count again when you [upgrade a rule pack](https://detection.studio/docs/detection-as-code/rule-packs). A rule for an event that stopped arriving in March converts, deploys and stays silent.

## Cost of the searches

Where you pay for compute or bytes scanned, a rule's schedule matters as much as its text. A search every 5 minutes with a 60-minute look-back reads each event 12 times.

| Habit | Cheaper form | What it gives up |
| --- | --- | --- |
| A look-back far longer than the delay | Interval plus the [measured delay](https://detection.studio/docs/time#late-events) | Events later than that |
| Raw Splunk searches for process rules | [`tstats` over an accelerated data model](https://detection.studio/docs/splunk#data-models-and-tstats) | Fields outside the model, and the storage the summaries take |
| Lake queries with no date | A range on the [partition column](https://detection.studio/docs/datalake) | Nothing |
| Label filters after the parser in Loki | [Stream labels and line filters](https://detection.studio/docs/loki) first | Nothing |
| `\|re: '.*certutil.*'` | `\|contains: 'certutil'` | Nothing, for a plain word |
| Low-severity rules every 5 minutes | Once an hour | Up to an hour of delay on alerts that don't page |

## Before you switch a source off

1. Convert your rules and list those that read the event. [Sentinel's version](https://detection.studio/docs/sentinel#two-data-stores) counts event IDs in the output.
2. Send the source to a [bucket with a retention period](https://detection.studio/docs/coverage/telemetry#keep-the-original) first, and load one day back to prove that you can.
3. Mark the affected techniques as Missing in the [coverage report](https://detection.studio/docs/coverage/effectiveness), so the saving and the gap are read together.
4. Update the source's [baseline](https://detection.studio/docs/data-quality/validation#a-baseline-per-source), or the volume check raises an alert about your own change.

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
