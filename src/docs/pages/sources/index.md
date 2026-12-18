---
icon: onboard
title: Log sources
description: The audit settings and collectors that your rules depend on.
badges: ["onboarding"]
---

A Sigma rule assumes that its log source exists, that it contains the fields the rule names, and that events arrive soon enough to be searched. None of that is true by default. Windows does not record command lines unless you ask it to, Sysmon is not installed by any SIEM agent, and API sources such as Okta arrive on a polling schedule.

A rule written against data that is not there converts, deploys and stays silent, and nothing tells you why. This page covers the common sources from the collector's side: what must be switched on, which path the events take, and what that path does to field names.

> [!FIELD] Microsoft, 2023
> After Storm-0558 used forged tokens to read mail in Exchange Online, Microsoft [moved detailed email access logs](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/) from Purview Audit (Premium) into the standard tier. Until then, a tenant on a standard licence had no record of which mail an attacker had opened. Before you write a rule, check that your licence and settings produce the events it reads.

## Windows audit settings

Most Windows rules in SigmaHQ use the `process_creation` category, and Windows can produce those events in two ways. Security event 4688 is built in, and Sysmon event 1 comes from a separate Microsoft tool. Both need configuration before they are useful.

Event 4688 needs two policy settings. The first turns on the event itself. The second adds the command line, and without it the `CommandLine` field is empty, so every rule that inspects arguments matches nothing.

```powershell [Process creation with command lines]
# 1. Record process creation (Advanced Audit Policy > Detailed Tracking)
auditpol /set /subcategory:"Process Creation" /success:enable

# 2. Include the command line (Group Policy: Administrative Templates >
#    System > Audit Process Creation > Include command line in process creation events)
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1
```

> [!WARNING] Event 4688 without command lines
> Missing the second setting is the most common onboarding mistake in Windows detection. The events still arrive, so dashboards look healthy, while every rule that inspects `CommandLine` matches nothing.

Sysmon records more than 4688, including hashes, the parent's command line and the original file name from the PE header. SigmaHQ's [log source guide](https://github.com/SigmaHQ/sigma/tree/master/documentation/logsource-guides) recommends it for that reason. The Elastic and Splunk Windows integrations only read the Sysmon channel, so Sysmon itself has to be installed separately with a configuration that includes process creation.

For that configuration, Florian Roth's [sysmon-config](https://github.com/Neo23x0/sysmon-config) and Olaf Hartong's [sysmon-modular](https://github.com/olafhartong/sysmon-modular) are the usual starting points. sysmon-modular builds the file from small modules, which makes each choice of telemetry easier to review.

PowerShell rules in the `ps_script` category read event 4104, which only exists when [Script Block Logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) is enabled under Administrative Templates > Windows Components > Windows PowerShell. PowerShell 7 has its own policy for the same setting, so a host with both versions needs both.

| Sigma log source | Produced by | Must be enabled |
| --- | --- | --- |
| `windows / process_creation` | Sysmon event 1, or Security 4688 | Sysmon installed, or 4688 with command lines |
| `windows / ps_script` | PowerShell event 4104 | Script Block Logging |
| `windows / security` | The Security channel | The relevant audit subcategories |
| `windows / sysmon` | The Sysmon channel | Sysmon installed with a configuration |

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon worked almost entirely with built-in tools such as `ntdsutil`, `netsh` and `wmic`, and the [hunting queries Microsoft published](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) match on command-line arguments alone. Without command lines in 4688 or Sysmon, that kind of living off the land is close to invisible.

## Elastic Agent

Elastic Agent collects data through integrations, and each integration writes to data streams named `logs-<integration>.<dataset>-<namespace>`. Sysmon events land in `logs-windows.sysmon_operational-default`, and the Security log lands in `logs-system.security-default`.

Pointing a converted rule at the right data stream is the cheapest performance improvement available in Elastic. The [Elastic Agent](/docs/elastic/agent) page shows the pipeline that does it.

The integrations also rename fields into the [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs). `Image` becomes `process.executable` and `CommandLine` becomes `process.command_line`, and the `ecs_windows` pipeline in the Elasticsearch backend knows these mappings. Integrations for cloud and identity sources rename fields too, but the backend has no built-in pipeline for them, so CloudTrail and Okta rules need a pipeline that you write.

[osquery](https://osquery.io/) is available as an integration as well. It runs scheduled SQL queries against the host and stores the results, which makes it good for inventory and hunting. Sigma has no standard log source for osquery results, so treat it as a hunting tool rather than a target for converted rules.

## Filebeat and Logstash

Many teams want their logs in two places: Elasticsearch for detection, and a cheap bucket such as S3 for retention and later hunting. Filebeat cannot do this alone, because it allows only one output. The usual answer is to send Filebeat to Logstash and let Logstash write to both.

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

This layout has two costs that are easy to miss. Filebeat only loads its index template and ingest pipelines automatically when it talks to Elasticsearch directly. With Logstash in between you must run `filebeat setup` yourself, or the events arrive without the field mappings your rules expect.

> [!WARNING] One full output stops both
> By default Logstash stops all outputs when one of them is down, so an S3 outage also stops detection. The [output isolator pattern](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md) gives each output its own persisted queue, at the cost of extra disk.

## API sources

Okta, GitHub and Google Workspace are not shipped by an agent on a host. A collector polls their APIs on a schedule, and the schedule sets the earliest moment a rule can see an event. Elastic's Okta integration polls every 60 seconds by default, its GitHub audit integration polls every hour, and Google publishes some Workspace reports hours after the activity.

A detection that searches the last five minutes by event time will miss most of these events. The [Late events](/docs/splunk/late-events) page solves the same problem for Splunk.

The collection path also decides the field names. SigmaHQ's Okta rules use Okta's own names, such as `eventType`. Splunk's Okta add-on keeps them, Elastic's integration renames `eventType` to `event.action`, and the Loki backend has a built-in pipeline for Okta logs shipped as JSON.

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

The Loki tab shows the built-in `loki_okta_system_log` pipeline, which expects each Okta event under an `event` key and prefixes every field with `event_`. Open its tab to see the mappings for the fields this rule uses.

> [!TIP] Check fields against a real sample
> Before deploying a rule for a new source, export a few hundred real events and check that every field in the rule exists in them with the expected name. A field that is missing from the sample will be missing in production too.

## References

- [SigmaHQ: Log source guides](https://github.com/SigmaHQ/sigma/tree/master/documentation/logsource-guides)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elastic integrations source](https://github.com/elastic/integrations/tree/main/packages)
- [Filebeat: Configure the output](https://github.com/elastic/beats/blob/main/docs/reference/filebeat/configuring-output.md)
- [Logstash: Pipeline-to-pipeline communication](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md)
- [Logstash S3 output plugin](https://github.com/logstash-plugins/logstash-output-s3)
- [Okta: System Log API](https://developer.okta.com/docs/reference/api/system-log/)
- [Neo23x0: sysmon-config](https://github.com/Neo23x0/sysmon-config)
- [Olaf Hartong: sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [Microsoft: Expanding cloud logging (2023)](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/)
- [Microsoft: Volt Typhoon living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
