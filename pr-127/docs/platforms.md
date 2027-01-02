# Detection architectures

> Compare search-driven, schema-driven, endpoint-native, metric-driven, data lake and stream-driven platforms by where fields resolve, how rules run and how a converted rule fails.

Source: https://detection.studio/docs/platforms

A field name that stops conversion on one platform can leave you with a deployed rule that returns nothing without warning on another. To choose a test, find out when the platform resolves field names and how its scheduler runs the query.

## Six architectures

| Architecture | Platforms | Fields resolve at | A wrong field name |
| --- | --- | --- | --- |
| Search-driven | [Splunk](https://detection.studio/docs/splunk), [Loki](https://detection.studio/docs/loki) log queries | Search time | Runs and returns zero rows |
| Schema-driven | [Sentinel](https://detection.studio/docs/sentinel), [Elastic](https://detection.studio/docs/elastic), [Google SecOps](https://detection.studio/docs/secops) | Ingest, into tables, ECS or UDM | Refused by some pipelines, silent in others |
| Endpoint-native | [Defender](https://detection.studio/docs/defender), [CrowdStrike](https://detection.studio/docs/crowdstrike), [SentinelOne](https://detection.studio/docs/sentinelone) | The vendor's own event model | Refused, dropped or widened, by vendor |
| Metric-driven | [Loki](https://detection.studio/docs/loki) ruler, Grafana alerting | Query time, then counted | Counts zero, which looks healthy |
| Data lake | [Athena, Databricks, ClickHouse](https://detection.studio/docs/datalake), [SQLite](https://detection.studio/docs/sqlite) | The table you point the query at | Query error, or no rows |
| Stream-driven | [RSigma](https://detection.studio/docs/rsigma) | The event as it arrives | Runs and matches nothing |

<Flow title="Stage where each architecture resolves fields" :steps="[
  { label: 'Sensor', kind: 'service', sub: 'endpoint-native, the vendor event model', icon: 'defender', etl: ['extract'] },
  { label: 'Ingest', kind: 'service', sub: 'schema-driven, tables, ECS or UDM', icon: 'elastic', etl: ['transform'] },
  { label: 'Storage', kind: 'store', sub: 'data lake, the table the query names', etl: ['load'] },
  { label: 'Search', kind: 'query', sub: 'search-driven, fields at search time', icon: 'splunk' },
  { label: 'Count', kind: 'query', sub: 'metric-driven, after the query runs', icon: 'loki' },
]" />

If you use Defender on laptops and Splunk for firewall and cloud logs, you'll need checks for each. Start with the failures each system can hide.

### Search-driven

On Splunk and Loki a broken rule still runs and returns zero rows, because both store events first and work out fields when a search runs. In Splunk, a missing index, a field name in the wrong case or a window that skips late events all look like a working rule. The [Splunk guide](https://detection.studio/docs/splunk) starts every search with a macro per log source, and schedules by `_indextime` so late events still reach a run. Converting with the `splunk_cim` pipeline moves the rule onto CIM data models and `tstats`. That turns some of the silence into errors, because `splunk_cim` refuses any Sigma field it can't map.

Design your Loki labels before the first conversion. The stream selector decides how many bytes a rule reads. Loki indexes only stream labels such as `service_name` and `host`, and reads every line inside the selected streams. Windows event logs belong elsewhere. Every string comparison converts to a case-insensitive regex, as Sigma ignores case and LogQL's `|=` doesn't.

### Schema-driven

A [pipeline](https://detection.studio/docs/data-quality/field-mapping) that names the wrong schema converts without an error, so check it against the schema your logs are in. Sentinel, Elastic and Google SecOps map fields before a rule sees them, into Log Analytics tables, ECS or UDM.

| Platform | Schema | Behaviour on an unmapped field |
| --- | --- | --- |
| Google SecOps | UDM, normalised at ingest | The `secops_udm` pipeline refuses the rule. Six of twenty SigmaHQ rules failed this way. |
| Microsoft Sentinel | One table per connector, or ASIM parser functions | `azure_monitor` sends Sysmon file and registry rules to `SecurityEvent`, where they match nothing. |
| Elastic | ECS, with each field's mapping deciding case | Lucene on a `keyword` field compares exact bytes, so an uppercase command line doesn't match. |

Schema-driven platforms also differ in rule types more than in syntax. Elastic offers custom query, EQL, ES|QL, threshold and new terms rules, and Sentinel runs scheduled rules every 5 minutes to every 14 days and NRT rules every minute. SecOps runs YARA-L rules. Content Manager can deploy them with `alerting: false` for a first week. A converted Sigma rule fills the query, and each guide shows the schedule, look-back and suppression it still needs.

### Endpoint-native

A Sysmon-shaped rule converts for Defender, CrowdStrike Falcon and SentinelOne into something that runs while asking a different question. Each vendor owns the agent, the event model and thousands of built-in detections, and designed its own tables rather than mirroring Windows event logs. Bring Sigma here for what the vendor can't know about, such as the admin tool only your helpdesk runs or a service account that shouldn't spawn a shell.

| Platform | Conversion trap | Check before deploying |
| --- | --- | --- |
| Defender XDR | The pipeline drops `EventID` from Security log rules without a warning. Correlation rules fail to convert. | Every Security log rule for a dropped event ID |
| CrowdStrike Falcon | Process events carry only the parent's file name. Three of twenty SigmaHQ rules converted and matched nothing. | Any query without `#event_simpleName` |
| SentinelOne | Both backends refuse `OriginalFileName`. In PowerQuery, `=` and `in` compare case and `contains` ignores it. | Brackets around every negated condition, if you convert with `sigma-cli` |

The vendor also decides how far back and how much a query can read. Advanced Hunting holds 30 days, a query returns at most 100,000 rows, and FalconForce found DLL load events sampled heavily. Neither SentinelOne backend writes a deployable rule, so each guide shows the deployment step, from custom detections to the `crowdstrike_correlation_rule` Terraform resource.

### Metric-driven

To the Loki ruler, a count of zero looks the same as a source that stopped writing. Add an `absent_over_time` alert per stream the rules read, which returns 1 once a stream has written nothing for the window. The ruler evaluates metric queries and sends the results to Alertmanager, and the backend's `ruler` format wraps each rule in `count_over_time`, so a rule fires on a count over a window.

Write correlation alerts for Loki by hand. In backend 0.17.0, the `ruler` and `grafana_alerting` formats write correlation rules as a Python dictionary that neither Loki nor Grafana parses. Other output converts them to a metric query whose `group-by` becomes the `by` clause, and it groups correctly on stream labels alone.

- [Correlation rules in Loki](https://detection.studio/docs/loki#correlation-rules): The same alerts written by hand.

### Data lake

Keep alerting in the SIEM, and use the lake to [retro-hunt](https://detection.studio/docs/datalake#retro-hunting-with-the-converted-predicate) a new rule over last spring's logs. Athena, Databricks and ClickHouse hold a year or more of logs as Parquet or Delta tables and bill by the byte scanned. None of them raises alerts the way a SIEM does.

The three SQL dialects treat case differently, and a plain equality on ClickHouse doesn't ignore case. A lake detection needs a scheduler around it, such as the Databricks `lakewatch` or ClickHouse `clickdetect` output formats, or EventBridge Scheduler for Athena. Objects reach S3 in batches, so the query needs a look-back longer than its interval.

- [SQLite](https://detection.studio/docs/sqlite): The first day of an incident, with a zip of exported logs and no SIEM.

### Stream-driven

[RSigma](https://detection.studio/docs/rsigma) holds the Sigma rules in memory and tests each event before it is stored, so there is no converted query, schedule or look-back. It can't search last week either, so the logs still need a home. By default it ignores `logsource`, and Windows rules fire on Linux events until you turn routing on.

Enforcement points such as [Cloudflare WAF](https://detection.studio/docs/edge/cloudflare) evaluate the same rule on each request, then block, challenge or log it.

## Platform setups

Ask who fixes a log source when it stops arriving. If the vendor's support desk does, you're on a managed platform. If your team fixes some sources and a vendor fixes the rest, you're running a hybrid SIEM, and if your team fixes every one of them, from the collector to the alert, you rolled your own and own every failure.

### Managed platform

You can't read the vendor's detection content. Test it the way an attacker meets it. CrowdStrike Falcon, Google SecOps, SentinelOne and Microsoft Defender run the agent, the parser and most of the detections. Replay an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test per technique on a canary host and search the console for the vendor's alert.

```powershell
Invoke-AtomicTest T1003.001 -GetPrereqs
Invoke-AtomicTest T1003.001
Invoke-AtomicTest T1003.001 -Cleanup
```

Record pass or miss with the date and agent version, since a parser update can turn a pass into a miss. Write a Sigma rule or turn on a [prevention setting](https://detection.studio/docs/resilience) for each miss, and time lag with the [canary rule](https://detection.studio/docs/health). The [CrowdStrike](https://detection.studio/docs/crowdstrike), [Google SecOps](https://detection.studio/docs/secops), [SentinelOne](https://detection.studio/docs/sentinelone) and [Defender](https://detection.studio/docs/defender) guides deploy Sigma as custom detections.

### Hybrid SIEM

On Microsoft Sentinel, Splunk or Elastic you write most of the rules, and a change to a connector, source or exclusion can break them without an error. Some sources come through vendor connectors or content packs.

| Change | Control |
| --- | --- |
| A connector update renames a field | Field mappings in a [pipeline](https://detection.studio/docs/data-quality/field-mapping) in Git, and the empty-field checks in [source and field validation](https://detection.studio/docs/data-quality/validation) |
| A source starts arriving 40 minutes late | Lag per source, measured against each rule's [look-back](https://detection.studio/docs/time) |
| An exclusion grows to cover a subnet | [Filter files](https://detection.studio/docs/filtering) with an owner and a review date |
| A content pack update or console edit overwrites a rule | A nightly diff of deployed rules against `main` |

A parser change can break a rule a week after CI proved its logic, so rerun each rule's true positive against production every week. Trigger it the way an attacker would, as [testing detections](https://detection.studio/docs/testing) shows. Wait for the look-back plus the source's lag, and ticket every rule that stayed quiet.

- [Microsoft Sentinel](https://detection.studio/docs/sentinel): Scheduled rules, with a lookup period that allows for ingestion delay.
- [Splunk](https://detection.studio/docs/splunk): Scheduled searches and throttling in Splunk.
- [Elastic](https://detection.studio/docs/elastic): Rule intervals, look-back and alert suppression.

### Roll your own

You should run a marker and canary rule per source family, as [detection health](https://detection.studio/docs/health) describes. Your team owns every stage from collector to alert. In a [data lake](https://detection.studio/docs/datalake), [Loki](https://detection.studio/docs/loki), [SQLite](https://detection.studio/docs/sqlite) or CSV exports, a forwarder stops, an upgrade moves a field, local time loses its zone or a webhook token expires, and nothing raises an error. Store event time and ingest time in separate columns from day one.

## Sigma and native queries

A native query picks up index names, exclusions and a threshold in production, and after a few months you can't tell which part is the detection.

### One rule

The rule below matches seven Windows discovery tools by process path, and the next two sections add exclusions and a threshold to it. The target pipelines map its field names to each SIEM's schema, so the rule itself only uses Sigma's names.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows,kusto@microsoft_xdr" focus="9-18"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "An attacker in jsmith's session runs whoami /all from cmd", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "An attacker in jsmith's session lists domain trusts with nltest", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest /domain_trusts"},
  {"_expect": false, "_note": "The user jsmith opens Notepad from the desktop", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe"}
]
```

`Image` becomes `process.executable` in Elastic and `FolderPath` in Defender, and those names stay in the pipeline and out of the rule. The Splunk query is one `IN` list, ES|QL spells out seven `ends_with(to_lower(...))` calls, and Defender's KQL names its table.

### Exclusions

IT admins and an inventory agent trip the discovery rule in its first week in production. The admins run `ipconfig` from their privileged access workstations, and the agent runs `systeminfo` on every host each night. In a native search those exclusions become `NOT` clauses in the middle of the query. Sigma keeps them in a [filter file](https://detection.studio/docs/filtering).

Before reading on, try to find the problem with this filter. The last test event is the same `nltest` an attacker ran, but from a stolen admin account on an ordinary workstation.

```sigma live exercise targets="splunk@splunk_windows,esql@ecs_windows" focus="9-18"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "An attacker on workstation WS-114 runs whoami /all from cmd", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": false, "_note": "An admin checks network settings from their privileged access workstation", "Computer": "PAW-02.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Image": "C:\\Windows\\System32\\ipconfig.exe", "CommandLine": "ipconfig /all"},
  {"_expect": false, "_note": "The inventory agent runs systeminfo as SYSTEM to collect hardware details", "Computer": "WS-201.corp.example", "User": "NT AUTHORITY\\SYSTEM", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "Image": "C:\\Windows\\System32\\systeminfo.exe", "CommandLine": "systeminfo /fo csv"},
  {"_expect": true, "_note": "An attacker uses the stolen adm-lee account on a workstation to list trusts", "Computer": "WS-114.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest /domain_trusts"}
]
```
```yaml filter focus="8-11"
title: Admins and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\adm-'
  selection_inventory:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
  condition: not 1 of selection_*
```

> [!SUCCESS]- Show the answer
> The filter trusts any `adm-` account wherever it runs, so the stolen account disappears along with the real admins. Pair the account with something the attacker doesn't control, which [Filtering false positives](https://detection.studio/docs/filtering) covers in depth. Here admins only work from their privileged access workstations, so the exclusion now requires both the account and a `PAW-` host.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows,kusto@microsoft_xdr" fails="kusto@microsoft_xdr" focus="9-18"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "An attacker on workstation WS-114 runs whoami /all from cmd", "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": false, "_note": "An admin checks network settings from their privileged access workstation", "Computer": "PAW-02.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Image": "C:\\Windows\\System32\\ipconfig.exe", "CommandLine": "ipconfig /all"},
  {"_expect": false, "_note": "The inventory agent runs systeminfo as SYSTEM to collect hardware details", "Computer": "WS-201.corp.example", "User": "NT AUTHORITY\\SYSTEM", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "Image": "C:\\Windows\\System32\\systeminfo.exe", "CommandLine": "systeminfo /fo csv"},
  {"_expect": true, "_note": "An attacker uses the stolen adm-lee account on a workstation to list trusts", "Computer": "WS-114.corp.example", "User": "CONTOSO\\adm-lee", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\nltest.exe", "CommandLine": "nltest /domain_trusts"}
]
```
```yaml filter focus="8-10"
title: Admins on their workstations and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\adm-'
    Computer|startswith: 'PAW-'
  selection_inventory:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
  condition: not 1 of selection_*
```
```yaml pipeline target="splunk" focus="6-8"
name: Contoso Splunk indexes
priority: 100
transformations:
  - id: sysmon_index
    type: add_condition
    conditions:
      index: sysmon
      sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
```

In the Splunk query, the index, the detection and both exclusions share one line, and nothing in it says which part is which. The index and sourcetype come from a site pipeline. In Sigma they stay three files, each with a title, an owner and its own history.

> [!FIELD] Splunk Threat Research Team, 2021
> Splunk's own detections separate exclusions the same way. The [whoami discovery detection](https://github.com/splunk/security_content/blob/develop/detections/endpoint/system_user_discovery_with_whoami.yml) in ESCU ends with a `system_user_discovery_with_whoami_filter` macro, a placeholder where each customer adds exclusions without editing the detection. Sigma filters apply the same idea across every rule and every backend.

The Defender tab now shows an error, because the `microsoft_xdr` pipeline rejects the filter's `Computer` field. Its field list for `DeviceProcessEvents` has no entry for that name, so you'd use `DeviceName` there.

- [Two processes per row](https://detection.studio/docs/defender#two-processes-per-row): What the Advanced hunting pipeline accepts.

### A threshold

A single `whoami` rarely justifies a page at night, but four different discovery commands from one user on one host within ten minutes usually is. A [correlation rule](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) expresses that threshold and refers to the base rule by name, so the base rule stays unchanged.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows" focus="22-33"
title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\whoami.exe'
      - '\nltest.exe'
      - '\systeminfo.exe'
      - '\ipconfig.exe'
      - '\net.exe'
      - '\net1.exe'
      - '\quser.exe'
  condition: selection
level: informational
---
title: Discovery burst on one host
correlation:
  type: value_count
  rules:
    - windows_discovery_command
  group-by:
    - Computer
    - User
  timespan: 10m
  condition:
    field: Image
    gte: 4
level: high
```
```yaml filter
title: Admins on their workstations and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\adm-'
    Computer|startswith: 'PAW-'
  selection_inventory:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
  condition: not 1 of selection_*
```
```yaml pipeline target="splunk"
name: Contoso Splunk indexes
priority: 100
transformations:
  - id: sysmon_index
    type: add_condition
    conditions:
      index: sysmon
      sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
```
```json replay
[
  {"note": "Four different discovery tools in two minutes", "alert": true, "every": "30s", "events": [
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "Image": "C:\\Windows\\System32\\whoami.exe"},
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "Image": "C:\\Windows\\System32\\ipconfig.exe"},
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "Image": "C:\\Windows\\System32\\net.exe"},
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "Image": "C:\\Windows\\System32\\nltest.exe"}
  ]},
  {"note": "A login script runs ipconfig.exe twenty times", "alert": false, "every": "10s", "events": [
    {"_times": 20, "Computer": "WS-114.corp.example", "User": "CONTOSO\\jsmith", "Image": "C:\\Windows\\System32\\ipconfig.exe"}
  ]},
  {"note": "An admin runs the same four tools from their admin workstation", "alert": false, "every": "30s", "events": [
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\adm-lee", "Image": "C:\\Windows\\System32\\whoami.exe"},
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\adm-lee", "Image": "C:\\Windows\\System32\\ipconfig.exe"},
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\adm-lee", "Image": "C:\\Windows\\System32\\net.exe"},
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\adm-lee", "Image": "C:\\Windows\\System32\\nltest.exe"}
  ]}
]
```

- [Correlation and sequencing](https://detection.studio/docs/correlation): The other correlation types.

The threshold now comes on the last line of the query. The exclusions are still in the middle of the first. Splunk adds `bin`, `stats dc(Image)` and a final `search value_count >= 4`, and ES|QL adds `date_trunc` buckets and `count_distinct`. The replayed runs under the rule show the count at work: twenty `ipconfig.exe` launches are one distinct tool.

- [Password spraying](https://detection.studio/docs/deeper/spraying): An explorer for correlation windows.

### Upkeep compared

| Task | Sigma | Native query |
| --- | --- | --- |
| Review an exclusion | A two-line diff in a titled filter file | A changed character range in a long string |
| Ownership | Engineers own rules, the platform team owns pipelines, the SOC (security operations centre) owns filters | Three teams edit the same line |
| Add a new agent exclusion | One line in one filter that names every rule | Find and edit every search that mentions it |
| Move SIEMs | Change the pipeline once | Rewrite every detection |

Commit the generated queries too, regenerated by CI, so a pull request shows the rule and the exact query it becomes.

## Native queries for hunting

Use Sigma for the detections you keep, and skip it for one-off queries. A 2 a.m. hunting question needs a query that runs once. Let the assistant write it natively. Joins across tables, lookups against asset data and baselines also belong in the native language, kept in version control with test data.

## References

- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [Azure Sentinel: ASIM process event parsers](https://github.com/Azure/Azure-Sentinel/tree/master/Parsers/ASimProcessEvent)
- [Grafana Loki: label best practices](https://github.com/grafana/loki/blob/main/docs/sources/get-started/labels/bp-labels.md)
- [FalconForce: MDE telemetry unreliability](https://medium.com/falconforce/microsoft-defender-for-endpoint-internals-0x03-mde-telemetry-unreliability-and-log-augmentation-ec6e7e5f406f)
- [Google: Content Manager for SecOps](https://github.com/chronicle/detection-rules/tree/main/tools/content_manager)
- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [Sigma filters](https://sigmahq.io/docs/meta/filters.html)
- [Splunk ESCU: System User Discovery With Whoami](https://github.com/splunk/security_content/blob/develop/detections/endpoint/system_user_discovery_with_whoami.yml)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
