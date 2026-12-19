---
icon: elastic
title: Elastic
description: ES|QL, EQL and Lucene, the ECS fields and data streams behind them, and where to run the rules.
badges: ["windows / process_creation", "windows / security", "elastalert"]
---

Elastic gives a detection engineer more choices than any other SIEM on this site. Windows data arrives under ECS (Elastic Common Schema) names in one data stream per integration, a rule can be written in three query languages, and it can run in Kibana's detection engine or in ElastAlert 2. Each of those choices changes what a converted Sigma rule matches, so this page takes them in the order you meet them: where the data lives, which language to convert to, how the rule is scheduled and imported, and which engine alerts on it.

> [!TIP] Do this
> 1. Convert with the `ecs_windows` pipeline and replace `from *` with your data streams in a pipeline.
> 2. Pick the language by job: EQL for string matching and sequences, ES|QL for counts.
> 3. Ship rules to Kibana with `sigma convert -t esql -p ecs_windows -f siem_rule_ndjson rules/ -o rules.ndjson`, fix the schedule as [tuning](/docs/elastic/tuning#interval-and-look-back) describes, and import the file with the [rules API](#converted-rule-fixes).
> 4. Pin pySigma-backend-elasticsearch 2.3.0 or later, and lowercase fields yourself in any ES|QL you edit by hand.

## ECS fields

Elastic Agent stores Windows data under [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) names rather than the Sysmon and Security log names that Sigma rules use, so every conversion needs the `ecs_windows` pipeline to rename the fields. The common process fields map one to one.

| Sigma | ECS |
|---|---|
| `Image` | `process.executable` |
| `CommandLine` | `process.command_line` |
| `OriginalFileName` | `process.pe.original_file_name` |
| `ParentImage` | `process.parent.executable` |
| `EventID` (Security) | `event.code` |

Security log fields without an ECS name are where hand edits go wrong. `LogonType` stays under `winlog.event_data` and compares as the string `"3"`, while the System integration also writes a readable name to `winlog.logon.type` (`Network`, `NewCredentials`), which Elastic's own rules query. Pick one of the two per rule and stick to it. `event.code` is a string as well, so keep the quotes in `event.code=="4625"` when you edit by hand, or ES|QL rejects the comparison.

## Data streams

Each integration writes to its own data stream, but a converted ES|QL rule starts with `from *` and reads every index in the cluster, which is slow and picks up anything that happens to share a field name. The pipeline below names the streams for every `process_creation` rule at once, so the query needs no edit after conversion.

```sigma live targets="esql@ecs_windows"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```
```yaml pipeline
name: Process data streams
priority: 100
allowed_backends:
  - esql
postprocessing:
  - id: process_streams
    type: replace
    pattern: '^from \* metadata'
    replacement: 'from logs-windows.sysmon_operational-*, logs-endpoint.events.process-* metadata'
    rule_conditions:
      - type: logsource
        category: process_creation
```

Add one postprocessing step per [log source](/docs/sources) category, using the streams your integrations write.

| Integration | Data stream | Sigma log source |
|---|---|---|
| Windows (Sysmon channel) | `logs-windows.sysmon_operational-*` | `windows / process_creation` and other Sysmon categories |
| System (Security channel) | `logs-system.security-*` | `windows / security` |
| Windows (forwarded events) | `logs-windows.forwarded-*` | `windows / security` through Windows Event Forwarding |
| Windows (PowerShell channel) | `logs-windows.powershell_operational-*` | `windows / ps_script` |
| Elastic Defend | `logs-endpoint.events.process-*` | `windows / process_creation` |

> [!WARNING] Overlaps and gaps
> Sysmon and Elastic Defend both write process starts with the same ECS fields, so a host running both alerts twice. Choose one stream per group of hosts and say so in the pipeline. Security events from Windows Event Forwarding land in `logs-windows.forwarded-*`, so a pipeline that names only `logs-system.security-*` misses every forwarded host.

## Three query languages

With the fields and streams settled, you'll need to choose a language. The certutil rule below converts to ES|QL, EQL and Lucene, and the interesting difference is how each one writes the `contains` match.

```sigma live targets="esql@ecs_windows,eql@ecs_windows,lucene@ecs_windows"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
```

Sigma promises that `contains` ignores case, and only some of the Elastic languages keep that promise on their own.

| Language | Use it for | Case-insensitive `contains` |
|---|---|---|
| ES\|QL | Stats, hunting, rare values | Yes from backend 2.3.0, which wraps fields in `to_lower`. `re` stays case-sensitive unless you add `\|i`. |
| EQL | Sequences (`sequence by host.id`) | Yes. The backend emits `like~`. |
| Lucene / KQL | Discover, dashboards, simple rules | Depends on the field's mapping. |

> [!WARNING] ES|QL itself is case-sensitive
> The [ES|QL docs](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/operators#esql-like) say `LIKE` and `RLIKE` match the exact string indexed. Backend 2.3.0 hides this by emitting `` ends_with(to_lower(`process.executable`), "\\certutil.exe") ``. Version 2.2.1 and earlier compared the raw field and missed `CERTUTIL -URLCACHE`, which the [CI engines job](/docs/ci#run-it-in-the-siem) catches in a real Elasticsearch.

You should pin the backend version in CI and keep an uppercase event in your tests, so a regression fails the build instead of a detection. If you edit converted ES|QL by hand, keep the `to_lower` calls and write the value in lowercase. [Case sensitivity](/docs/elastic/tuning#case-sensitivity) covers Lucene and the `.caseless` fields.

> [!FIELD] Elastic detection-rules, 2026
> In December 2026, 87 rule files in [elastic/detection-rules](https://github.com/elastic/detection-rules) call `TO_LOWER` before they compare strings, for example `EVAL cmdline_lower = TO_LOWER(process.command_line)`. Hand-written ES|QL needs the step that 2.3.0 now adds for you.

## Rule types

Kibana asks for a rule type before it asks for a query, and a query written for one type rarely moves to another, so decide the type first. This is how they map to Sigma.

| You want to find | Rule type | Sigma source |
|---|---|---|
| A known value or pattern | Custom query | Any rule, `lucene` target |
| Events in order, or an expected event that does not arrive | EQL | Rules and some correlations, `eql` target |
| Counts or computed values | ES\|QL | Rules and count correlations, `esql` target |
| A burst of volume | Threshold | Hand-built from a correlation |
| A value seen for the first time | New terms | No Sigma equivalent |

> [!TIP] Turn a noisy Sigma rule into a new terms rule
> "No Sigma equivalent" doesn't mean you can't reuse the rule. Convert it to `lucene`, paste the query into a new terms rule, and set `new_terms_fields` to `["host.id", "user.name"]` with `history_window_start: now-30d`. A certutil rule that fires daily then alerts only when a user runs it on a host where they haven't in the past 30 days. Elastic's [new terms guide](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/new-terms.md) allows up to three fields, evaluates at most 100 value combinations per document, and warns against absolute dates, as the range then grows on every run. Keep high-cardinality fields such as `process.command_line` out of the list, or every event looks new.

EQL sequences are the type most missed on other platforms, because they catch behaviour whose strings you cannot predict. Five failed logons followed by a success takes three lines.

```text [EQL: failed logons, then a success]
sequence by user.name with maxspan=10m
  [authentication where event.outcome == "failure"] with runs=5
  [authentication where event.outcome == "success"]
```

## Counting failed logons

The correlation below counts failed logons per source address and fires at 20 in ten minutes. Before reading on, look at the events and try to fix the base rule so that only remote logon failures are counted.

```sigma live tutorial targets="lucene@ecs_windows,esql@ecs_windows,eql@ecs_windows" focus="7-9"
title: Failed logon
id: 5b7c2d91-3e4f-4a6b-8c9d-0e1f2a3b4c5d
name: failed_remote_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
---
title: Many failed logons from one source
correlation:
  type: event_count
  rules:
    - failed_remote_logon
  group-by:
    - IpAddress
  timespan: 10m
  condition:
    gte: 20
level: medium
```
```json events
[
  {"_expect": true, "_note": "A remote client fails a network logon as alice", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"},
  {"_expect": true, "_note": "A remote client fails an RDP logon as bob", "EventID": 4625, "LogonType": 10, "TargetUserName": "bob", "IpAddress": "198.51.100.7"},
  {"_expect": false, "_note": "The backup service account fails a service logon", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-"},
  {"_expect": false, "_note": "Carol mistypes her password at the local console", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1"}
]
```

`EventID: 4625` counts every failed logon, including a service retrying a stale password with no remote source, so a busy file server can reach 20 on its own. Restrict the base rule to network (type 3) and remote interactive (type 10) logons.

```sigma live targets="lucene@ecs_windows,esql@ecs_windows,eql@ecs_windows" focus="7-12"
title: Failed remote logon
id: 5b7c2d91-3e4f-4a6b-8c9d-0e1f2a3b4c5d
name: failed_remote_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType:
      - 3
      - 10
  condition: selection
---
title: Many failed logons from one source
correlation:
  type: event_count
  rules:
    - failed_remote_logon
  group-by:
    - IpAddress
  timespan: 10m
  condition:
    gte: 20
level: medium
```
```json events
[
  {"_expect": true, "_note": "A remote client fails a network logon as alice", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"},
  {"_expect": true, "_note": "A remote client fails an RDP logon as bob", "EventID": 4625, "LogonType": 10, "TargetUserName": "bob", "IpAddress": "198.51.100.7"},
  {"_expect": false, "_note": "The backup service account fails a service logon", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-"},
  {"_expect": false, "_note": "Carol mistypes her password at the local console", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1"}
]
```

The three targets count in different ways, and the differences decide which one you deploy.

| Target | Output | Catch |
|---|---|---|
| `lucene` | Query DSL with a `terms` aggregation and `bucket_selector` | A `_search` body, not a Kibana rule |
| `esql` | Fixed ten-minute buckets with `date_trunc` | 12 failures at 10:08 and 8 at 10:11 do not reach 20 |
| `eql` | `sequence by source.ip` with `runs=20` | EQL [limits](https://github.com/elastic/elasticsearch/blob/main/docs/reference/query-languages/eql/eql-syntax.md) `runs` to 100 |

## Converted rule fixes

Before you import a converted rule, compare it with Elastic's [prebuilt rules](https://github.com/elastic/detection-rules), which handle edge cases the converter leaves to you. These are the habits worth copying from them.

| Habit | Why |
|---|---|
| Set `timestamp_override = "event.ingested"` and a 9 minute lookback | The `siem_rule` default of 5 minutes plus 1 misses [late events](/docs/late-events) |
| Keep `_id` in ES\|QL rules | Elastic deduplicates alerts by `_id`. `KEEP` or `DROP` without it can alert twice. Stack 9.4 adds `METADATA _id` at run time, while 9.3 and earlier need it in your `FROM` |
| Use `:`, `in~`, `like~` and `regex~` in hand-written EQL | They ignore case |
| List spellings in KQL, as in `process.name:(CMD.EXE or Cmd.exe or cmd.exe)` | Keyword fields compare with case |
| Use triple-quoted strings for paths in ES\|QL `LIKE` | Backslash escapes both the pattern and the string literal |
| Prefer [alert suppression](https://www.elastic.co/docs/solutions/security/detect-and-alert/alert-suppression) to exceptions | Suppression keeps the first alert, while an exception hides the activity. It needs a paid subscription, so on Basic the fallback is a narrow Sigma filter |

Once the file holds the fixes, the detection engine's import endpoint loads it. The command below follows Kibana's own [import script](https://github.com/elastic/kibana/blob/main/x-pack/solutions/security/plugins/security_solution/server/lib/detection_engine/scripts/import_rules.sh), and `overwrite=true` replaces rules that share a `rule_id`, so your CI job can run it on every merge.

```bash
curl -u "$KIBANA_USER:$KIBANA_PASSWORD" -H 'kbn-xsrf: true' -H 'elastic-api-version: 2023-10-31' \
  -X POST "$KIBANA_URL/api/detection_engine/rules/_import?overwrite=true" \
  --form file=@rules.ndjson
```

## ElastAlert or Elastic Security

The last choice is which engine runs the rule. [ElastAlert 2](https://github.com/jertel/elastalert2) is an Apache 2.0 Python service that queries the cluster on a schedule and sends matches to more than 40 [alerters](https://github.com/jertel/elastalert2/blob/master/docs/source/alerts.rst). People choose it for alert routing without a paid licence, rules as YAML files in git, the `flatline` and `spike` rule types, and OpenSearch support. The original Yelp ElastAlert is [archived](https://github.com/YelpArchive/elastalert), so check which one a tutorial installs.

The Elastic Security engine has more than 1,000 prebuilt rules, a triage queue, exceptions, and rule monitoring that shows [execution gaps](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/fill-rule-gaps.md). It runs EQL sequences and ES|QL `STATS`, which ElastAlert does not. ElastAlert is one more service to run, and its [FAQ](https://github.com/jertel/elastalert2/blob/master/docs/source/recipes/faq.rst) warns that an Elasticsearch 8 upgrade means recreating its writeback indices.

Licensing drives most of the debate. Prebuilt rules work on Basic, but [rule actions](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md) to Slack, Jira or PagerDuty, alert suppression and machine learning rules need a paid tier. Check the subscription matrix for your exact version and deployment type.

> [!FIELD] CISA Logging Made Easy, 2025
> CISA's free [Logging Made Easy](https://github.com/cisagov/lme-docs/blob/main/docs/integrations/elastalert.md) keeps detection in Kibana and uses ElastAlert 2 only to watch `.alerts-security.alerts-*` and send notifications, because Elastic needs a paid licence to send security alerts to Slack, Teams or email.

On Elastic's own stack, run detections in Elastic Security on any tier, import `siem_rule_ndjson`, keep Sigma in git, and keep exclusions in [Sigma filters](/docs/pipelines/filters) so they survive a reimport. On the free tier, add ElastAlert 2 as a notifier on the alerts index, as CISA does. Use ElastAlert 2 as the engine only on OpenSearch, on a platform built on it such as [Security Onion](https://github.com/Security-Onion-Solutions/securityonion-docs/blob/master/elastalert.rst), or when you need `flatline` or `spike`. Generate those rules from Sigma so you can move again.

## Converting for ElastAlert

The ElastAlert backend lives inside [pySigma-backend-elasticsearch](https://github.com/SigmaHQ/pySigma-backend-elasticsearch) as the `elastalert` target, next to the Kibana formats. Of those, `siem_rule_ndjson` is the one the Kibana importer accepts.

| Target | Formats in backend 2.3.0 |
|---|---|
| `lucene` | `default`, `kibana_ndjson`, `dsl_lucene`, `siem_rule`, `siem_rule_ndjson` |
| `eql` | `default`, `eqlapi`, `siem_rule`, `siem_rule_ndjson` |
| `esql` | `default`, `kibana_ndjson`, `siem_rule`, `siem_rule_ndjson` |
| `elastalert` | `default` (one ElastAlert rule per Sigma rule) |

`ecs_windows` is not marked for `elastalert`, so `sigma-cli` needs `--disable-pipeline-check`. The pipeline still works, because the ElastAlert backend builds on the Lucene one. This is the certutil rule with `sigma-cli` 4.2.0 and backend 2.3.0.

```bash
sigma convert -t elastalert -p ecs_windows --disable-pipeline-check rules/certutil_download.yml
```

```yaml [sigma-cli output]
description: Certutil used to download a file with -urlcache.
filter:
- query:
    query_string:
      query: "(process.executable:*\\\\certutil.exe OR process.pe.original_file_name:CertUtil.exe)
        AND process.command_line:(*\\-urlcache* OR *\\/urlcache* OR *\u2013urlcache*
        OR *\u2014urlcache* OR *\u2015urlcache*)"
index: '*'
name: Certutil download
priority: 3
type: any
```

The output is the query part of a rule. ElastAlert 2 [requires](https://github.com/jertel/elastalert2/blob/master/docs/source/ruletypes.rst) an `alert` setting, and the backend writes none. Add `alert`, a real `index` list, and `query_key` with `realert` for per-host suppression in a deployment step. The Lucene `query_string` is case-sensitive on `keyword` fields, so `*\-urlcache*` misses `-URLCACHE`. The [tuning page](/docs/elastic/tuning) covers `.caseless` subfields.

The failed logon correlation becomes a native `frequency` rule, which is one of the better arguments for the target.

```yaml [sigma-cli output, elastalert target]
description: ''
filter:
- query:
    query_string:
      query: winlog.channel:Security AND (event.code:4625 AND (winlog.event_data.LogonType:(3
        OR 10)))
index: '*'
name: Many failed logons from one source
num_events: 20
priority: 2
query_key:
- source.ip
timeframe:
  minutes: 10
type: frequency
```

The backend supports `event_count` and `value_count` correlations over one base rule. It refuses `temporal` correlations, multi-rule correlations, and `lt` or `lte` conditions.

## References

- [Kibana: import_rules.sh example](https://github.com/elastic/kibana/blob/main/x-pack/solutions/security/plugins/security_solution/server/lib/detection_engine/scripts/import_rules.sh)
- [ES|QL: LIKE](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/operators#esql-like)
- [EQL syntax](https://github.com/elastic/elasticsearch/blob/main/docs/reference/query-languages/eql/eql-syntax.md)
- [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs)
- [Elastic Agent: Windows integration](https://www.elastic.co/docs/reference/integrations/windows)
- [Elastic Agent: System integration](https://www.elastic.co/docs/reference/integrations/system)
- [Data stream naming scheme](https://www.elastic.co/docs/reference/fleet/data-streams)
- [Elastic: Choose the right rule type](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/choose-the-right-rule-type.md)
- [Elastic: Alert suppression](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/alert-suppression.md)
- [Elastic: Common rule settings](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md)
- [elastic/detection-rules](https://github.com/elastic/detection-rules)
- [pySigma Elasticsearch backend](https://github.com/SigmaHQ/pySigma-backend-elasticsearch)
- [ElastAlert 2](https://github.com/jertel/elastalert2)
- [ElastAlert 2: Rule types and settings](https://github.com/jertel/elastalert2/blob/master/docs/source/ruletypes.rst)
- [ElastAlert 2: Alerters](https://github.com/jertel/elastalert2/blob/master/docs/source/alerts.rst)
- [ElastAlert 2: FAQ](https://github.com/jertel/elastalert2/blob/master/docs/source/recipes/faq.rst)
- [CISA Logging Made Easy: ElastAlert2 integration](https://github.com/cisagov/lme-docs/blob/main/docs/integrations/elastalert.md)
- [Security Onion: ElastAlert](https://github.com/Security-Onion-Solutions/securityonion-docs/blob/master/elastalert.rst)
- [Elastic: New terms rules](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/new-terms.md)
- [Elastic: ES|QL rules and alert deduplication](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/esql.md)
- [Elastic Security Labs: AI-assisted ES|QL detection rule creation](https://www.elastic.co/security-labs/ai-esql-detection-rule-creation)
