---
icon: stream
title: Detection architectures
description: Compare search-driven, schema-driven, endpoint-native, metric-driven and data lake platforms by where fields resolve, how rules run and how a converted rule fails.
---

The same Sigma rule converts for Splunk, Sentinel, Falcon, Loki and Athena. Each platform resolves field names at a different stage and runs the query on a different scheduler. Those two choices decide whether a broken rule fails at conversion or deploys and returns nothing. The platforms below are grouped by architecture, with a link to each platform guide.

## Five architectures

| Architecture | Platforms | Fields resolve at | A wrong field name |
| --- | --- | --- | --- |
| Search-driven | [Splunk](/docs/splunk), [Loki](/docs/loki) log queries | Search time | Runs and returns zero rows |
| Schema-driven | [Sentinel](/docs/sentinel), [Elastic](/docs/elastic), [Google SecOps](/docs/secops) | Ingest, into tables, ECS or UDM | Refused by some pipelines, silent in others |
| Endpoint-native | [Defender](/docs/defender), [CrowdStrike](/docs/crowdstrike), [SentinelOne](/docs/sentinelone) | The vendor's own event model | Refused, dropped or widened, by vendor |
| Metric-driven | [Loki](/docs/loki) ruler, Grafana alerting | Query time, then counted | Counts zero, which looks healthy |
| Data lake | [Athena, Databricks, ClickHouse](/docs/datalake), [SQLite](/docs/sqlite) | The table you point the query at | Query error, or no rows |

Many teams run two of these, such as Defender on laptops and Splunk for firewall and cloud logs. Test each source the way its own architecture fails.

### Search-driven

Splunk and Loki store events first and work out fields when a search runs. A converted Splunk rule with no index, a field name in the wrong case or a window that skips late events still runs and returns zero rows, which looks like a working rule. The [Splunk guide](/docs/splunk) starts every search with a macro per log source, and schedules by `_indextime` so late events still reach a run. Converting with the `splunk_cim` pipeline moves the rule onto CIM data models and `tstats`. That turns some of the silence into errors, because `splunk_cim` refuses any Sigma field it can't map.

Loki indexes only stream labels such as `service_name` and `host`, and reads every line inside the selected streams. The stream selector decides how many bytes a rule reads, so label design comes before the first conversion. Windows event logs belong elsewhere. Every string comparison converts to a case-insensitive regex, as Sigma ignores case and LogQL's `|=` doesn't.

### Schema-driven

Sentinel, Elastic and Google SecOps map fields before a rule sees them, into Log Analytics tables, ECS or UDM. The [pipeline](/docs/schemas) has to name the schema the data is in. A pipeline that names the wrong one converts without an error.

| Platform | Schema | Behaviour on an unmapped field |
| --- | --- | --- |
| Google SecOps | UDM, normalised at ingest | The `secops_udm` pipeline refuses the rule. Six of twenty SigmaHQ rules failed this way. |
| Microsoft Sentinel | One table per connector, or ASIM parser functions | `azure_monitor` sends Sysmon file and registry rules to `SecurityEvent`, where they match nothing. |
| Elastic | ECS, with each field's mapping deciding case | Lucene on a `keyword` field compares exact bytes, so an uppercase command line doesn't match. |

Schema-driven platforms also differ in rule types more than in syntax. Elastic offers custom query, EQL, ES|QL, threshold and new terms rules. Sentinel runs scheduled rules every 5 minutes to every 14 days and NRT rules every minute. SecOps runs YARA-L rules. Content Manager can deploy them with `alerting: false` for a first week. A converted Sigma rule fills the query, and each guide shows the schedule, look-back and suppression it still needs.

### Endpoint-native

Defender, CrowdStrike Falcon and SentinelOne own the agent, the event model and thousands of built-in detections. Their tables were designed by the vendor rather than mirrored from Windows event logs. A Sysmon-shaped rule converts into something that runs while asking a different question. Bring Sigma here for what the vendor can't know about, such as the admin tool only your helpdesk runs or a service account that shouldn't spawn a shell.

| Platform | Conversion trap | Check before deploying |
| --- | --- | --- |
| Defender XDR | The pipeline drops `EventID` from Security log rules without a warning. Correlation rules fail to convert. | Every Security log rule for a dropped event ID |
| CrowdStrike Falcon | Process events carry only the parent's file name. Three of twenty SigmaHQ rules converted and matched nothing. | Any query without `#event_simpleName` |
| SentinelOne | Both backends refuse `OriginalFileName`. PowerQuery turns `endswith` into `contains`. | Every `contains` in a rule that used an anchor |

Retention and limits come from the vendor too. Advanced Hunting holds 30 days, a query returns at most 100,000 rows, and FalconForce found DLL load events sampled heavily. Neither SentinelOne backend writes a deployable rule, so each guide shows the deployment step, from custom detections to the `crowdstrike_correlation_rule` Terraform resource.

### Metric-driven

The Loki ruler evaluates metric queries and sends the results to Alertmanager. The backend's `ruler` format wraps each rule in `count_over_time`, so a rule fires on a count over a window, and a count of zero looks the same as a source that stopped writing. Add an `absent_over_time` alert per stream the rules read. It returns 1 once a stream has written nothing for the window.

Correlation rules convert to a metric query whose `group-by` becomes the `by` clause, and the converted output groups correctly on stream labels alone. In backend 0.17.0, the `ruler` and `grafana_alerting` formats write correlation rules as a Python dictionary that neither Loki nor Grafana parses. The [Loki guide](/docs/loki#correlation-rules) writes those alerts by hand.

### Data lake

Athena, Databricks and ClickHouse hold a year or more of logs as Parquet or Delta tables and bill by the byte scanned. None of them raises alerts the way a SIEM does. Keep alerting in the SIEM. Use the lake to [retro-hunt](/docs/datalake#retro-hunting-with-the-converted-predicate) a new rule over last spring's logs.

The three SQL dialects treat case differently, and a plain equality on ClickHouse doesn't ignore case. A lake detection needs a scheduler around it, such as the Databricks `lakewatch` or ClickHouse `clickdetect` output formats, or EventBridge Scheduler for Athena. Objects reach S3 in batches, so the query needs a look-back longer than its interval. [SQLite](/docs/sqlite) covers the first day of an incident, with a zip of exported logs and no SIEM.

Enforcement points such as [Cloudflare WAF](/docs/edge/cloudflare) evaluate the same rule on each request, then block, challenge or log it.

## Platform setups

Ask who fixes a log source when it stops arriving. If the vendor's support desk does, you're on a managed platform. If your team fixes some sources and a vendor fixes the rest, you're running a hybrid SIEM, and if your team fixes every one of them, from the collector to the alert, you rolled your own and own every failure.

### Managed platform

CrowdStrike Falcon, Google SecOps, SentinelOne and Microsoft Defender run the agent, the parser and most detection content. You can't read that content, so test it the way an attacker meets it. Replay an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test per technique on a canary host and search the console for the vendor's alert.

```powershell
Invoke-AtomicTest T1003.001 -GetPrereqs
Invoke-AtomicTest T1003.001
Invoke-AtomicTest T1003.001 -Cleanup
```

Record pass or miss with the date and agent version. A parser update can turn a pass into a miss. Write a Sigma rule or turn on a [prevention setting](/docs/resilience) for each miss, and time lag with the [canary rule](/docs/health). The [CrowdStrike](/docs/crowdstrike), [Google SecOps](/docs/secops), [SentinelOne](/docs/sentinelone) and [Defender](/docs/defender) guides deploy Sigma as custom detections.

### Hybrid SIEM

Your team runs Microsoft Sentinel, Splunk or Elastic and writes most rules. Some sources come through vendor connectors or content packs. These changes break coverage without an error.

| Change | Control |
| --- | --- |
| A connector update renames a field | Field mappings in a [pipeline](/docs/schemas) in Git, and the empty-field checks in [data quality](/docs/data-quality) |
| A source starts arriving 40 minutes late | Lag per source, measured against each rule's [look-back](/docs/time) |
| An exclusion grows to cover a subnet | [Filter files](/docs/filtering) with an owner and a review date |
| A content pack update or console edit overwrites a rule | A nightly diff of deployed rules against `main` |

CI proves a rule's logic on merge, but a parser change can still break it a week later, so rerun each rule's true positive against production every week, the way an attacker would trigger it, as [testing detections](/docs/testing) shows. Wait for the look-back plus the source's lag, and ticket every rule that stayed quiet. The [Sentinel](/docs/sentinel), [Splunk](/docs/splunk) and [Elastic](/docs/elastic) guides cover scheduled rules and suppression.

### Roll your own

In a [data lake](/docs/datalake), [Loki](/docs/loki), [SQLite](/docs/sqlite) or CSV exports, your team owns every stage from collector to alert. A forwarder stops, an upgrade moves a field, local time loses its zone or a webhook token expires, and nothing raises an error. Run a marker and canary rule per source family, as [detection health](/docs/health) describes. Store event time and ingest time in separate columns from day one.

## References

- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [Azure Sentinel: ASIM process event parsers](https://github.com/Azure/Azure-Sentinel/tree/master/Parsers/ASimProcessEvent)
- [Grafana Loki: label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md)
- [FalconForce: MDE telemetry unreliability](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x03-mde-telemetry-unreliability-and-log-augmentation-ec6e7e5f406f)
- [Google: Content Manager for SecOps](https://github.com/chronicle/detection-rules/tree/main/tools/content_manager)
