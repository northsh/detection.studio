---
icon: onboard
title: Log sources
description: Which path your events take, what each hop does to them, and the settings rules depend on.
badges: ["onboarding"]
---

A rule only fires if its events exist, carry the fields it names, and arrive before the search runs. Each of those is decided by the collection path, so look at the path before you write the rule.

> [!TIP] Do this first
> 1. Turn on command lines for 4688 or install Sysmon (commands below).
> 2. Find your source's path in the diagrams and note who transforms the fields.
> 3. Pull a few hundred real events and check every field in the rule exists with that name.
> 4. For pulled sources, widen the search window past the polling interval.

## Reading the diagrams

Each diagram shows one path from source to search. The badge says who starts the transfer: **push** means the source or its agent sends events, and **pull** means a collector polls an API on a schedule. The chips on each hop show which stage of ETL happens there.

| Stage | What it does | Why a rule cares |
| --- | --- | --- |
| Extract | Reads events from the log, file, socket or API | Nothing is collected unless an input names it |
| Transform | Parses, renames and enriches fields | Decides the field names your pipeline must map to |
| Load | Writes to the index, table or bucket you search | Decides the index or table the rule must target |
| Buffer | Queues events while the next hop is slow or down | Decides whether an outage loses events or delays them |

Pulled sources add a delay equal to the polling interval. Pushed sources lose events during an outage unless some hop buffers them.

## Windows audit settings

Windows records process creation in two ways, and both need configuration. Security event 4688 is built in but leaves `CommandLine` empty until a second policy is set. Sysmon event 1 adds hashes, the parent command line and `OriginalFileName`, and no SIEM agent installs it for you.

```powershell [Process creation with command lines]
# 1. Record process creation (Advanced Audit Policy > Detailed Tracking)
auditpol /set /subcategory:"Process Creation" /success:enable

# 2. Include the command line (Group Policy: Administrative Templates >
#    System > Audit Process Creation > Include command line in process creation events)
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1
```

> [!WARNING] Event 4688 without command lines
> The events still arrive, so dashboards look healthy, while every rule that inspects `CommandLine` matches nothing. Check one 4688 event by hand after rollout.

| Sigma log source | Produced by | Must be enabled |
| --- | --- | --- |
| `windows / process_creation` | Sysmon event 1, or Security 4688 | Sysmon with a configuration, or 4688 with command lines |
| `windows / ps_script` | PowerShell event 4104 | [Script Block Logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows), separately for PowerShell 7 |
| `windows / security` | The Security channel | The relevant audit subcategories |
| `windows / sysmon` | The Sysmon channel | Sysmon installed with a configuration |

Start Sysmon from [sysmon-modular](https://github.com/olafhartong/sysmon-modular) or [sysmon-config](https://github.com/Neo23x0/sysmon-config). I prefer sysmon-modular, because each telemetry choice is a small module you can review in a pull request.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon worked almost entirely with built-in tools such as `ntdsutil`, `netsh` and `wmic`, and the [hunting queries Microsoft published](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) match on command-line arguments alone. Without command lines, none of them can fire.

## Splunk Universal Forwarder

<Flow title="Windows host to Splunk" mode="push" :steps="[
  { label: 'Event log', sub: 'Sysmon, Security', etl: ['extract'] },
  { label: 'Universal Forwarder', sub: 'no parsing', via: 'reads', etl: ['extract', 'buffer'] },
  { label: 'Indexer', sub: 'props and transforms', via: 'TCP 9997', etl: ['transform', 'load'] },
  { label: 'Search', sub: 'add-on extractions', via: 'search time', etl: ['transform'], accent: true },
]" />

The forwarder ships raw events and leaves parsing to the indexer. Most field names come from the add-on at search time, so the [Splunk](/docs/splunk) Add-on for Sysmon must be installed on the search head as well as the indexers. A rule that searches `Image` on a search head without the add-on matches nothing.

## Elastic Agent

<Flow title="Windows host to Elasticsearch" mode="push" :steps="[
  { label: 'Event log', sub: 'Sysmon, Security', etl: ['extract'] },
  { label: 'Elastic Agent', sub: 'integration input', via: 'reads', etl: ['extract', 'buffer'] },
  { label: 'Ingest pipeline', sub: 'renames to ECS', via: 'bulk API', etl: ['transform'] },
  { label: 'Data stream', sub: 'logs-windows.*', via: 'writes', etl: ['load'], accent: true },
]" />

The ingest pipeline inside Elasticsearch does the renaming, so `Image` becomes `process.executable` and `CommandLine` becomes `process.command_line`. The backend's `ecs_windows` [pipeline](/docs/pipelines) knows these names, and the [Elastic Agent](/docs/elastic/agent) page shows how to target the data stream. Agent buffers in memory only, because Fleet doesn't let you configure a [disk queue](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md).

## Filebeat and Logstash

<Flow title="Filebeat to two destinations" mode="push" :steps="[
  { label: 'Filebeat', sub: 'memory or disk queue', etl: ['extract', 'buffer'] },
  { label: 'Logstash', sub: 'filters, persisted queue', via: 'beats 5044', etl: ['transform', 'buffer'] },
  { label: 'Elasticsearch + S3', sub: 'detection and retention', via: 'two outputs', etl: ['load'], accent: true },
]" />

Filebeat allows one output, so teams that want detection and cheap retention put Logstash in the middle.

```yaml [filebeat.yml]
output.logstash:
  hosts: ["logstash.internal:5044"]
```

```ruby [logstash.conf]
input {
  beats { port => 5044 }
}
output {
  elasticsearch {
    hosts   => ["https://es.internal:9200"]
    api_key => "${ES_API_KEY}"
    index   => "%{[@metadata][beat]}-%{[@metadata][version]}"
    action  => "create"
  }
  s3 {
    bucket   => "security-log-archive"
    region   => "eu-west-1"
    prefix   => "filebeat/%{+YYYY/MM/dd}/"
    encoding => "gzip"
    codec    => "json_lines"
  }
}
```

| Pitfall | Fix |
| --- | --- |
| Filebeat loads index templates and ingest pipelines only when it talks to Elasticsearch directly | Run `filebeat setup` once against Elasticsearch |
| One blocked output stops every output, so an S3 outage stops detection | Give each output its own queue with the [output isolator pattern](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md) |

## Microsoft Sentinel

<Flow title="Host to Sentinel" mode="push" :steps="[
  { label: 'Event log', sub: 'Security, Sysmon', etl: ['extract'] },
  { label: 'Azure Monitor Agent', sub: 'data collection rule', via: 'XPath query', etl: ['extract', 'buffer'] },
  { label: 'DCR transformation', sub: 'KQL at ingestion', via: 'HTTPS', etl: ['transform'] },
  { label: 'Log Analytics', sub: 'SecurityEvent, Event', via: 'writes', etl: ['load'], accent: true },
]" />

The data collection rule decides which events are extracted, through XPath queries, and which columns are kept, through an optional KQL transformation. Security events land in `SecurityEvent` and Sysmon events land in `Event`, so the Kusto backend's pipeline choice must match. The [Sentinel](/docs/sentinel) page covers that choice.

## Syslog and appliances

<Flow title="Firewall to SIEM" mode="push" :steps="[
  { label: 'Appliance', sub: 'firewall, proxy', etl: ['extract'] },
  { label: 'Syslog relay', sub: 'rsyslog, syslog-ng', via: 'UDP or TCP 514', etl: ['buffer'] },
  { label: 'SIEM parser', sub: 'add-on, integration', via: 'forwards', etl: ['transform', 'load'], accent: true },
]" />

Appliances push and don't retry, so UDP loses events whenever the relay is busy or down. Send over TCP where the appliance allows it, and give the relay a disk queue. The SIEM parser decides every field name, so map the rule to the parser's output.

## API sources

<Flow title="Okta to Elasticsearch" mode="pull" :steps="[
  { label: 'Okta System Log', sub: 'REST API', etl: ['extract'] },
  { label: 'Elastic Agent', sub: 'Okta integration', via: 'polls every 60s', etl: ['extract'] },
  { label: 'Ingest pipeline', sub: 'eventType to event.action', via: 'bulk API', etl: ['transform'] },
  { label: 'Data stream', sub: 'logs-okta.system-*', via: 'writes', etl: ['load'], accent: true },
]" />

Okta, GitHub and Google Workspace are pulled. Elastic's Okta integration polls every 60 seconds by default, its GitHub audit integration polls every hour, and Google publishes some Workspace reports hours late. A search over the last five minutes by event time misses most of these events; the [Late events](/docs/splunk/late-events) page shows the fix.

The path also decides the field names. Splunk's Okta add-on keeps Okta's `eventType`, Elastic renames it to `event.action`, and the [Loki](/docs/loki) backend has a built-in pipeline for Okta JSON. Switch tabs to see each.

```sigma live targets="splunk,esql,loki@loki_okta_system_log" focus="5-9"
title: Okta MFA reset or deactivated
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.mfa.factor.deactivate
      - user.mfa.factor.reset_all
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "factor removed", "eventType": "user.mfa.factor.deactivate", "actor": {"alternateId": "helpdesk@example.com"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "normal login", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
]
```
```yaml pipeline target="splunk" focus="7"
name: Okta in Splunk
priority: 100
transformations:
  - id: okta_sourcetype
    type: add_condition
    conditions:
      sourcetype: OktaIM2:log
```
```yaml pipeline target="esql" focus="7,14"
name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
      actor.alternateId: user.name
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-okta.system-*'
```

The Loki tab uses the built-in `loki_okta_system_log` pipeline, which expects each event under an `event` key and prefixes every field with `event_`.

## Edge logs

<Flow title="Cloudflare to a bucket or SIEM" mode="push" :steps="[
  { label: 'Cloudflare edge', sub: 'HTTP requests', etl: ['extract'] },
  { label: 'Logpush job', sub: 'fields and filters', via: 'per dataset', etl: ['extract', 'buffer'] },
  { label: 'R2, S3 or HEC', sub: 'batched files', via: 'pushes batches', etl: ['load'], accent: true },
]" />

Logpush selects fields and filters records, then pushes batches, so events reach the destination in groups. Field names stay as Cloudflare's own, such as `ClientIP`, until your SIEM's integration renames them. The [Cloudflare](/docs/edge/cloudflare) page converts rules for the edge itself instead.

> [!FIELD] Microsoft, 2023
> After Storm-0558 used forged tokens to read mail in Exchange Online, Microsoft [moved detailed mail access logs](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/) into the standard licence tier. Until then, most tenants had no record of which mail an attacker opened. Check what your licence produces before you write the rule.

## References

- [SigmaHQ: Log source guides](https://github.com/SigmaHQ/sigma/tree/master/documentation/logsource-guides)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elastic integrations source](https://github.com/elastic/integrations/tree/main/packages)
- [Elastic Agent and Beats comparison](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md)
- [Filebeat: Configure the output](https://github.com/elastic/beats/blob/main/docs/reference/filebeat/configuring-output.md)
- [Logstash: Pipeline-to-pipeline communication](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md)
- [Okta: System Log API](https://developer.okta.com/docs/reference/api/system-log/)
- [Olaf Hartong: sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [Neo23x0: sysmon-config](https://github.com/Neo23x0/sysmon-config)
- [Microsoft: Expanding cloud logging (2023)](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/)
- [Microsoft: Volt Typhoon living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
