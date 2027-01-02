---
icon: stream
title: Detection architectures
description: Compare search-driven, schema-driven, endpoint-native, metric-driven, data lake and stream-driven platforms by where fields resolve, how rules run and how a converted rule fails.
---

Suppose you convert a rule that relies on a field your platform doesn't recognise. If the converter checks the target schema, you may find out about the problem before you have a query to run. Other systems let you schedule the query and leave you wondering why it comes back empty every time.

To decide how to test the rule, find out when your platform resolves field names and how it schedules the query. The examples below follow those decisions through several common architectures, including the cases where a test in one part of your system won't tell you much about the others.

## Six architectures

| Architecture | Platforms | Fields resolve at | A wrong field name |
| --- | --- | --- | --- |
| Search-driven | [Splunk](/docs/splunk), [Loki](/docs/loki) log queries | Search time | Runs and returns zero rows |
| Schema-driven | [Sentinel](/docs/sentinel), [Elastic](/docs/elastic), [Google SecOps](/docs/secops) | Ingest, into tables, ECS or UDM | Refused by some pipelines, silent in others |
| Endpoint-native | [Defender](/docs/defender), [CrowdStrike](/docs/crowdstrike), [SentinelOne](/docs/sentinelone) | The vendor's own event model | Refused, dropped or widened, by vendor |
| Metric-driven | [Loki](/docs/loki) ruler, Grafana alerting | Query time, then counted | Counts zero, which looks healthy |
| Data lake | [Athena, Databricks, ClickHouse](/docs/datalake), [SQLite](/docs/sqlite) | The table you point the query at | Query error, or no rows |
| Stream-driven | [RSigma](/docs/rsigma) | The event as it arrives | Runs and matches nothing |

<Flow title="Stage where each architecture resolves fields" :steps="[
  { label: 'Sensor', kind: 'service', sub: 'endpoint-native, the vendor event model', icon: 'defender', etl: ['extract'] },
  { label: 'Ingest', kind: 'service', sub: 'schema-driven, tables, ECS or UDM', icon: 'elastic', etl: ['transform'] },
  { label: 'Storage', kind: 'store', sub: 'data lake, the table the query names', etl: ['load'] },
  { label: 'Search', kind: 'query', sub: 'search-driven, fields at search time', icon: 'splunk' },
  { label: 'Count', kind: 'query', sub: 'metric-driven, after the query runs', icon: 'loki' },
]" />

If you use Defender on laptops and Splunk for firewall and cloud logs, you'll need checks for each. Start with the failures each system can hide.

### Search-driven

On Splunk and Loki a broken rule still runs and returns zero rows, because both store events first and work out fields when a search runs. In Splunk, a missing index, a field name in the wrong case or a window that skips late events all look like a working rule. The [Splunk guide](/docs/splunk) starts every search with a macro per log source, and schedules by `_indextime` so late events still reach a run. Converting with the `splunk_cim` pipeline moves the rule onto CIM data models and `tstats`. That turns some of the silence into errors, because `splunk_cim` refuses any Sigma field it can't map.

In Loki, the labels you give each stream determine how much data a rule has to read. Loki indexes only the stream labels, such as `service_name` and `host`. If several servers write to one stream, a rule looking for activity on a single server may have to read every line from every server in the time window. Plan the labels before your first conversion.

The cost of searching inside each line matters too. Sigma ignores case and LogQL's `|=` doesn't, so the backend converts string comparisons to case-insensitive regular expressions. For Windows event logs, consider a different store.

### Schema-driven

With a defined schema, check how the incoming events are mapped before you choose a [pipeline](/docs/data-quality/field-mapping). A pipeline for the wrong schema may still produce a query. Compare its field names with the ones in your Log Analytics tables for Sentinel, ECS for Elastic or UDM for Google SecOps.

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

The vendor also decides how far back and how much a query can read. Advanced Hunting usually holds 30 days of data, or 90 days on supported tables with an eligible licence. A query returns at most 100,000 rows. FalconForce also found heavy sampling of DLL load events. Neither SentinelOne backend writes a deployable rule, so each guide shows the deployment step, from custom detections to the `crowdstrike_correlation_rule` Terraform resource.

### Metric-driven

To the Loki ruler, a count of zero looks the same as a source that stopped writing. Add an `absent_over_time` alert per stream the rules read, which returns 1 once a stream has written nothing for the window. The ruler evaluates metric queries and sends the results to Alertmanager, and the backend's `ruler` format wraps each rule in `count_over_time`, so a rule fires on a count over a window.

Write correlation alerts for Loki by hand. In backend 0.17.0, the `ruler` and `grafana_alerting` formats write correlation rules as a Python dictionary that neither Loki nor Grafana parses. Other output converts them to a metric query whose `group-by` becomes the `by` clause, and it groups correctly on stream labels alone.

<Cards>
<Card href="/docs/loki#correlation-rules" title="Correlation rules in Loki">The same alerts written by hand.</Card>
</Cards>

### Data lake

When you write a new rule, you may want to [retro-hunt](/docs/datalake#retro-hunting-with-the-converted-predicate) over last spring's logs. If you keep a year or more of events in Parquet or Delta tables, you can search them with an engine such as Athena, Databricks or ClickHouse. Keep your scheduled alerts in the SIEM, as these engines handle alerting differently.

Before you run that search, check how you pay for it. On a plan that charges for bytes scanned, even a query that returns a single event can cost you a year's worth of reads if the engine has to scan every file.

The three SQL dialects treat case differently, and a plain equality on ClickHouse doesn't ignore case. A lake detection needs a scheduler around it, such as the Databricks `lakewatch` or ClickHouse `clickdetect` output formats, or EventBridge Scheduler for Athena. Objects reach S3 in batches, so the query needs a look-back longer than its interval.

<Cards>
<Card href="/docs/sqlite">The first day of an incident, with a zip of exported logs and no SIEM.</Card>
</Cards>

### Stream-driven

[RSigma](/docs/rsigma) holds the Sigma rules in memory and tests each event before it is stored, so there is no converted query, schedule or look-back. It can't search last week either, so the logs still need a home. By default it ignores `logsource`, and Windows rules fire on Linux events until you turn routing on.

Enforcement points such as [Cloudflare WAF](/docs/edge/cloudflare) evaluate the same rule on each request, then block, challenge or log it.

## Platform setups

Think about the last time a log stopped arriving. If you had to open a support ticket with the vendor to restore it, that's a part of the system they manage. In a hybrid SIEM the answer depends on which source went quiet.

Where your team built the system and operates it from collector to alert, you'll also need to decide who investigates a failure at each stage. The checks below reflect how much of that path you can inspect yourself.

### Managed platform

You can't read the vendor's detection content. Test it the way an attacker meets it. CrowdStrike Falcon, Google SecOps, SentinelOne and Microsoft Defender run the agent, the parser and most of the detections. Replay an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test per technique on a canary host and search the console for the vendor's alert.

```powershell
Invoke-AtomicTest T1003.001 -GetPrereqs
Invoke-AtomicTest T1003.001
Invoke-AtomicTest T1003.001 -Cleanup
```

Record pass or miss with the date and agent version, since a parser update can turn a pass into a miss. Write a Sigma rule or turn on a [prevention setting](/docs/resilience) for each miss, and time lag with the [canary rule](/docs/health). The [CrowdStrike](/docs/crowdstrike), [Google SecOps](/docs/secops), [SentinelOne](/docs/sentinelone) and [Defender](/docs/defender) guides deploy Sigma as custom detections.

### Hybrid SIEM

On Microsoft Sentinel, Splunk or Elastic you write most of the rules, and a change to a connector, source or exclusion can break them without an error. Some sources come through vendor connectors or content packs.

| Change | Control |
| --- | --- |
| A connector update renames a field | Field mappings in a [pipeline](/docs/data-quality/field-mapping) in Git, and the empty-field checks in [source and field validation](/docs/data-quality/validation) |
| A source starts arriving 40 minutes late | Lag per source, measured against each rule's [look-back](/docs/time) |
| An exclusion grows to cover a subnet | [Filter files](/docs/filtering) with an owner and a review date |
| A content pack update or console edit overwrites a rule | A nightly diff of deployed rules against `main` |

A parser change can break a rule a week after CI proved its logic, so rerun each rule's true positive against production every week. Trigger it the way an attacker would, as [testing detections](/docs/testing) shows. Wait for the look-back plus the source's lag, and ticket every rule that stayed quiet.

<Cards>
<Card href="/docs/sentinel">Scheduled rules, with a lookup period that allows for ingestion delay.</Card>
<Card href="/docs/splunk">Scheduled searches and throttling in Splunk.</Card>
<Card href="/docs/elastic">Rule intervals, look-back and alert suppression.</Card>
</Cards>

### Roll your own

You should run a marker and canary rule per source family, as [detection health](/docs/health) describes. Your team owns every stage from collector to alert. In a [data lake](/docs/datalake), [Loki](/docs/loki), [SQLite](/docs/sqlite) or CSV exports, a forwarder stops, an upgrade moves a field, local time loses its zone or a webhook token expires, and nothing raises an error. Store event time and ingest time in separate columns from day one.

## Sigma and native queries

The first version of a native query may be easy to recognise months later. Once you've added local index names, exceptions for routine jobs and a threshold for paging, it takes more effort to find the part that describes the activity.

Follow the same rule through the examples below. At each step, look at which parts of the query would have to change if you moved it to another platform.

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

IT admins and an inventory agent trip the discovery rule in its first week in production. The admins run `ipconfig` from their privileged access workstations, and the agent runs `systeminfo` on every host each night. In a native search those exclusions become `NOT` clauses in the middle of the query. Sigma keeps them in a [filter file](/docs/filtering).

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
> The filter trusts any `adm-` account wherever it runs, so the stolen account disappears along with the real admins. Pair the account with something the attacker doesn't control, which [Filtering false positives](/docs/filtering) covers in depth. Here admins only work from their privileged access workstations, so the exclusion now requires both the account and a `PAW-` host.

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

<Cards>
<Card href="/docs/defender#two-processes-per-row" title="Two processes per row">What the Advanced hunting pipeline accepts.</Card>
</Cards>

### A threshold

A single `whoami` rarely justifies a page at night, but four different discovery commands from one user on one host within ten minutes usually do. A [correlation rule](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) expresses that threshold and refers to the base rule by name, so the base rule stays unchanged.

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

<Cards>
<Card href="/docs/correlation">The other correlation types.</Card>
</Cards>

Look at the Splunk query again. If you follow it from the two exclusions in the first line through `bin` and `stats dc(Image)` to the final `search value_count >= 4`, you can see which events contribute to the count and what has to happen for an alert to fire.

ES|QL uses `date_trunc` buckets and `count_distinct`. In the replayed runs below the rule, twenty launches of `ipconfig.exe` count as one distinct tool.

<Cards>
<Card href="/docs/deeper/spraying">An explorer for correlation windows.</Card>
</Cards>

### Upkeep compared

| Task | Sigma | Native query |
| --- | --- | --- |
| Review an exclusion | A two-line diff in a titled filter file | A changed character range in a long string |
| Ownership | Engineers own rules, the platform team owns pipelines, the SOC (security operations centre) owns filters | Three teams edit the same line |
| Add a new agent exclusion | One line in one filter that names every rule | Find and edit every search that mentions it |
| Move SIEMs | Change the pipeline once | Rewrite every detection |

Commit the generated queries too, regenerated by CI, so a pull request shows the rule and the exact query it becomes.

## Native queries for hunting

If you're trying to answer one question about an incident at two in the morning and you only expect to run the query once, you can ask the assistant to write it in the platform's native language.

When you find yourself coming back to that query, consider which parts you could keep as a Sigma rule. You may still need the native language for joins across tables, asset lookups or baselines. Keep those queries in version control too, along with the data you use to test them.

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
