---
icon: elastic
title: ElastAlert or Elastic Security?
description: Choosing between ElastAlert 2 and the Elastic Security detection engine.
badges: ["elastalert", "licensing", "correlations"]
---

Teams that keep their logs in Elasticsearch or OpenSearch sooner or later ask the same question. Should detections run in the Elastic Security detection engine inside Kibana, or in [ElastAlert 2](https://github.com/jertel/elastalert2), the open source alerting service that sits next to the cluster? The answer decides where your rules live, how analysts tune them, how alerts reach people and what you pay for.

The debate is older than most current SIEM deployments, and both sides have a point. This page sets out what each option does, where the licensing lines fall, what the Sigma tooling produces for each, and what I would choose in each situation.

## The options

There are four realistic places to run detections against Elastic-style data. The Elastic Security detection engine is built into Kibana and is the default for anyone running Elastic's own stack. ElastAlert 2 is a separate Python service that queries the cluster on a schedule and sends matches to an alerter. Kibana's general alerting and the older Watcher API also exist, but they are general-purpose tools with no triage queue, so few teams build a detection programme on them. OpenSearch, the fork of Elasticsearch 7.10.2, has its own Security Analytics plugin.

| Option | Runs | Query languages | Sigma path |
|---|---|---|---|
| Elastic Security detection engine | Inside Kibana | KQL, Lucene, EQL, ES\|QL | `lucene`, `eql`, `esql` targets with `siem_rule_ndjson` output |
| ElastAlert 2 | Separate service | Query DSL, Lucene `query_string`, ES\|QL (partial) | `elastalert` target, then add an alerter by hand |
| OpenSearch Security Analytics | Inside OpenSearch | Sigma rules directly | Import the Sigma YAML |
| Watcher | Inside Elasticsearch | Query DSL in JSON | Only in the retired `sigmac` (`xpack-watcher`) |

> [!FIELD] Yelp, 2022
> The original ElastAlert was written at Yelp. Its last commit, in November 2022, changed the [README](https://github.com/YelpArchive/elastalert) to say it is no longer maintained and to point to ElastAlert 2. Old blog posts and Docker images still reference `Yelp/elastalert`, so check which one a tutorial installs before you follow it.

## Elastic Security rule types

The detection engine offers seven rule types, and Elastic's own guide to [choosing a rule type](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/choose-the-right-rule-type.md) orders them as a decision flow. Sigma rules map onto three of them directly. A plain Sigma rule becomes a custom query (Lucene) or an ES|QL rule, and a correlation can become an EQL sequence or an aggregating ES|QL query.

| Rule type | What it finds | Sigma source |
|---|---|---|
| Custom query | Known values and patterns, in KQL or Lucene | Any rule, `lucene` target |
| Event correlation (EQL) | Ordered sequences and missing events | Rules and some correlations, `eql` target |
| ES\|QL | Aggregated or computed conditions | Rules and count correlations, `esql` target |
| Threshold | Volume per group of fields | Hand-built from a correlation's intent |
| New terms | A value seen for the first time | No Sigma equivalent |
| Indicator match | Events that match a threat intel index | No Sigma equivalent |
| Machine learning | Anomalies from a trained job | No Sigma equivalent |

Licensing is where most of the heat in this debate comes from. Elastic's current documentation does not give one table of rule types per tier. Instead, each feature page says it needs "the appropriate subscription", and the tiers themselves are listed on the subscriptions page. What the documentation does state clearly is listed below.

- Installing, enabling, updating and adding exceptions to prebuilt rules works on every tier from Basic upwards, according to the [prebuilt rules capability table](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/install-prebuilt-rules.md).
- Editing prebuilt rules in place requires Enterprise. On lower tiers you duplicate the rule and edit the copy.
- [Machine learning rules](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/machine-learning.md) and [alert suppression](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/alert-suppression.md) each need a paid subscription.
- Rule actions, which send alerts to Slack, Jira, PagerDuty and similar systems, need "the appropriate license" according to the [rule settings page](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md).
- ES|QL rules that use cross-cluster search need Enterprise, according to the [cross-cluster search page](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/cross-cluster-search-detection-rules.md).

> [!WARNING] Check the subscription page for your version
> Tier boundaries change between releases and differ between self-managed, Elastic Cloud and Serverless. Before you design around a feature, confirm it against the subscription matrix for the exact version and deployment type you run.

## The case for ElastAlert 2

The strongest argument for ElastAlert 2 is alert routing without a licence. ElastAlert 2 ships with more than 40 [alerters](https://github.com/jertel/elastalert2/blob/master/docs/source/alerts.rst), including Slack, email, Jira, PagerDuty, OpsGenie, TheHive, Microsoft Teams through Power Automate, and plain HTTP POST. All of it is Apache 2.0 licensed. For a small team on the free tier, that is the difference between alerts reaching a phone and alerts sitting in a Kibana page that nobody has open.

> [!FIELD] CISA Logging Made Easy, 2025
> CISA's free [Logging Made Easy](https://github.com/cisagov/lme-docs/blob/main/docs/integrations/elastalert.md) project keeps detection in Kibana and uses ElastAlert 2 only to watch the `.alerts-security.alerts-*` index and send notifications. Its documentation gives the reason directly: Elastic needs a paid licence to send security alerts to Slack, Teams or email, and ElastAlert 2 does it for free.

The second argument is that ElastAlert 2 rules are plain YAML files on disk. They live in git, go through code review and deploy with the same tools as everything else, without an API call to Kibana. The third is reach: ElastAlert 2 runs against both [Elasticsearch and OpenSearch](https://github.com/jertel/elastalert2/blob/master/README.md), so a team that moved to OpenSearch after Elastic's 2021 licence change can keep the same rules.

ElastAlert 2 also has rule types with no direct equivalent among the detection engine's types. `flatline` fires when expected events stop arriving, `spike` compares one window with the one before it, and `cardinality` counts distinct values. `realert` and `query_key` provide per-key suppression, which in Kibana is a paid feature.

> [!FIELD] Security Onion, 2024
> Security Onion's Detections module, rolled out through the 2.4 releases in 2024, [converts every enabled Sigma rule into an ElastAlert 2 rule](https://github.com/Security-Onion-Solutions/securityonion-docs/blob/master/elastalert.rst) and regenerates them on each sync. Tuning happens as Sigma too: a custom filter is added as `and not 1 of sofilter*` to the rule's condition, so the exclusion stays in the rule rather than in a separate exception store.

## The case for Elastic Security

The strongest argument for the detection engine is everything around the query. Elastic ships more than 1,000 prebuilt rules, maintained in the open in [elastic/detection-rules](https://github.com/elastic/detection-rules). Alerts land in a triage queue with cases, Timeline investigation and process ancestry. Exceptions and value lists let analysts tune a noisy rule from the alert itself. Rule monitoring shows failed runs and [execution gaps](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/fill-rule-gaps.md), and recent versions can fill gaps automatically on the right subscription.

The second argument is maintenance. ElastAlert 2 is one more service to deploy, monitor and upgrade, with its own writeback index in the cluster. Its [FAQ](https://github.com/jertel/elastalert2/blob/master/docs/source/recipes/faq.rst) warns that upgrading to Elasticsearch 8 requires deleting and recreating those indices, and that leaving the old ones can leave the cluster unusable. If ElastAlert stops, Kibana's rule monitoring has no way to show that detection has stopped too.

The third argument is the query language. ElastAlert 2 added ES|QL filters in [version 2.31.0](https://github.com/jertel/elastalert2/blob/master/CHANGELOG.md), but with limits: no aggregation rule types, no scrolling, and no OpenSearch. EQL sequences are not available at all. If your detections depend on sequences or on `STATS` in ES|QL, the native engine is the only place they run.

## What I would do

On Elastic's own stack, run detections in the Elastic Security engine, whatever the tier. Convert Sigma rules to the `siem_rule_ndjson` format and import them, keep the Sigma source in git as the record of intent, and use [Sigma filters](/docs/pipelines/filters) for environment exclusions so they survive a reimport. The engine's monitoring, exceptions and triage queue are worth more than ElastAlert's extra rule types.

If you are on the free tier and need alerts in Slack or a pager, add ElastAlert 2 as a notifier on the alerts index, as CISA's Logging Made Easy does. That keeps one detection engine and one place to tune, and ElastAlert 2 only forwards what the engine has already decided.

ElastAlert 2 wins as the detection engine in three cases. The first is OpenSearch, where it is a mature option alongside Security Analytics. The second is a platform such as Security Onion that already builds on it. The third is a need for `flatline` or `spike` logic that you would otherwise write by hand. In those cases, generate the rules from Sigma rather than writing ElastAlert YAML directly, so you can move again later.

## Converting for ElastAlert

The legacy `sigmac` converter had two ElastAlert targets, `elastalert` and `elastalert-dsl`, and many older guides still show them. `sigmac` is [no longer maintained](https://github.com/SigmaHQ/legacy-sigmatools). In pySigma there is no separate ElastAlert package on PyPI. Instead, the ElastAlert backend lives inside [pySigma-backend-elasticsearch](https://github.com/SigmaHQ/pySigma-backend-elasticsearch), which added it in version 1.1.4 in November 2024. In `sigma-cli` its target is `elastalert`, next to `lucene`, `eql` and `esql`.

Each of the four Elastic targets offers different output formats, and the format decides what you can import where. The plain formats are for hunting and testing, and the `siem_rule_ndjson` formats are what the Kibana rule importer accepts.

| Target | Formats in backend 2.2.1 |
|---|---|
| `lucene` | `default`, `kibana_ndjson`, `dsl_lucene`, `siem_rule`, `siem_rule_ndjson` |
| `eql` | `default`, `eqlapi`, `siem_rule`, `siem_rule_ndjson` |
| `esql` | `default`, `kibana_ndjson`, `siem_rule`, `siem_rule_ndjson` |
| `elastalert` | `default` (one ElastAlert rule per Sigma rule) |

The `elastalert` target requires a [processing pipeline](/docs/pipelines), but the `ecs_windows` pipeline is only marked for the other Elastic targets. `sigma-cli` therefore refuses the combination until you pass `--disable-pipeline-check`. The pipeline still works, because the ElastAlert backend builds on the Lucene one. This is the output for the certutil rule from the [Elastic overview](/docs/elastic), produced by `sigma-cli` 4.2.0 with backend 2.2.1:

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

The output is not a complete rule. ElastAlert 2 [requires](https://github.com/jertel/elastalert2/blob/master/docs/source/ruletypes.rst) an `alert` setting on every rule, and the backend does not write one. The index is `*`, which searches every index in the cluster. Treat the generated file as the query part of a rule and add the rest in a deployment step. The example below is written by hand around the converted query and shows the settings most deployments add.

```yaml [rules/certutil_download.yaml (hand-written around the converted query)]
name: Certutil download
type: any
index: logs-windows.sysmon_operational-*,logs-endpoint.events.process-*
filter:
- query:
    query_string:
      query: "(process.executable:*\\\\certutil.exe OR process.pe.original_file_name:CertUtil.exe)
        AND process.command_line:(*\\-urlcache* OR *\\/urlcache* OR *\u2013urlcache*
        OR *\u2014urlcache* OR *\u2015urlcache*)"
# One alert per host every 30 minutes, however many times it fires
query_key: host.name
realert:
  minutes: 30
include: ["host.name", "user.name", "process.command_line"]
alert:
- slack
slack_webhook_url: "https://hooks.slack.com/services/REPLACE/ME"
```

> [!WARNING] Lucene in ElastAlert is case-sensitive too
> ElastAlert sends the converted query as a Lucene `query_string`, so it inherits Lucene's behaviour on `keyword` fields. `process.command_line:*\-urlcache*` will not match `-URLCACHE`. The [tuning page](/docs/elastic/tuning) covers the `.caseless` subfields and other fixes.

## Counting failed logons

Count correlations are where the backends differ most, and the differences matter when you choose a platform. The Sigma correlation below counts failed logons per source address and fires at 20 in ten minutes. The base rule decides which failures reach the counter, and as written it passes all of them.

Before reading on, look at the events and try to fix the base rule so that only remote logon failures are counted.

```sigma live targets="lucene@ecs_windows,esql@ecs_windows,eql@ecs_windows" focus="7-9"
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
  {"_expect": true, "_note": "network logon", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"},
  {"_expect": true, "_note": "RDP logon", "EventID": 4625, "LogonType": 10, "TargetUserName": "bob", "IpAddress": "198.51.100.7"},
  {"_expect": false, "_note": "service logon", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-"},
  {"_expect": false, "_note": "console typo", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1"}
]
```

The service account and the console typo are counted, because `EventID: 4625` matches every failed logon on the host. A service with a stale password fails on every retry, and those failures carry no remote source at all. Counted by `IpAddress`, they either pile into one group of placeholder values or crowd out the real signal. Restricting the base rule to network (type 3) and remote interactive (type 10) logons fixes it.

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
  {"_expect": true, "_note": "network logon", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"},
  {"_expect": true, "_note": "RDP logon", "EventID": 4625, "LogonType": 10, "TargetUserName": "bob", "IpAddress": "198.51.100.7"},
  {"_expect": false, "_note": "service logon", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-"},
  {"_expect": false, "_note": "console typo", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1"}
]
```

Now compare the three outputs, because each one counts in a different way. The Lucene target produces a query DSL search for the `_search` API, with a `terms` aggregation on `source.ip` and a `bucket_selector`, rather than a Kibana rule. The ES|QL target groups events into fixed ten-minute buckets with `date_trunc`, so 12 failures at 10:08 and 8 more at 10:11 land in different buckets and never reach 20. The EQL target writes a `sequence by source.ip` with `runs=20`, and EQL [limits](https://github.com/elastic/elasticsearch/blob/main/docs/reference/query-languages/eql/eql-syntax.md) `runs` to between 1 and 100, so a threshold of 150 cannot be expressed that way.

The `elastalert` target turns the same correlation into a native `frequency` rule, which is one of the better arguments for it. `query_key` replaces the group-by, and `num_events` with `timeframe` replaces the condition.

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

> [!NOTE] Limits of the ElastAlert correlation output
> The backend supports `event_count` and `value_count` correlations over a single base rule. It refuses `temporal` and `temporal_ordered` correlations, correlations over more than one rule, and `lt` or `lte` conditions on event counts.

## References

- [ElastAlert 2](https://github.com/jertel/elastalert2)
- [ElastAlert 2: Rule types and settings](https://github.com/jertel/elastalert2/blob/master/docs/source/ruletypes.rst)
- [ElastAlert 2: Alerters](https://github.com/jertel/elastalert2/blob/master/docs/source/alerts.rst)
- [ElastAlert 2: Writing filters (ES|QL limits)](https://github.com/jertel/elastalert2/blob/master/docs/source/recipes/writing_filters.rst)
- [ElastAlert 2: FAQ](https://github.com/jertel/elastalert2/blob/master/docs/source/recipes/faq.rst)
- [Original ElastAlert (archived)](https://github.com/YelpArchive/elastalert)
- [pySigma Elasticsearch backend](https://github.com/SigmaHQ/pySigma-backend-elasticsearch)
- [Sigma legacy tools (sigmac)](https://github.com/SigmaHQ/legacy-sigmatools)
- [Elastic: Choose the right rule type](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/choose-the-right-rule-type.md)
- [Elastic: Install prebuilt rules](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/install-prebuilt-rules.md)
- [Elastic: Common rule settings](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/common-rule-settings.md)
- [Elastic: Alert suppression](https://github.com/elastic/docs-content/blob/main/solutions/security/detect-and-alert/alert-suppression.md)
- [Elastic: EQL syntax](https://github.com/elastic/elasticsearch/blob/main/docs/reference/query-languages/eql/eql-syntax.md)
- [CISA Logging Made Easy: ElastAlert2 integration](https://github.com/cisagov/lme-docs/blob/main/docs/integrations/elastalert.md)
- [Security Onion: ElastAlert](https://github.com/Security-Onion-Solutions/securityonion-docs/blob/master/elastalert.rst)
- [Security Onion: Sigma](https://github.com/Security-Onion-Solutions/securityonion-docs/blob/master/sigma.rst)
- [OpenSearch Security Analytics](https://github.com/opensearch-project/documentation-website/blob/main/_security-analytics/index.md)
- [AWS: Introducing OpenSearch](https://aws.amazon.com/blogs/opensource/introducing-opensearch/)
