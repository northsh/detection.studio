---
icon: onboard
title: Log sources
description: How to collect Windows, syslog, API, SaaS and cloud audit logs so your rules have events to match.
badges: ["onboarding"]
---

A rule only fires if its events exist, carry the fields it names, and arrive before the search runs. All three are decided by how you collect the log, long before anyone writes a rule, so collection is where I'd spend the first week with any new source. This page goes source by source, from Windows hosts to cloud audit logs.

> [!NOTE] Self-managed collection
> This page assumes you run the agents, relays and inputs yourself. Cloud-native SIEMs hide some of these hops, but most of the advice carries over: check the fields, the delay and what happens during an outage.

> [!TIP] Do this first
> 1. Turn on 4688 with command lines and script block logging, then install Sysmon.
> 2. Find your source's path below and note which hop renames the fields.
> 3. Pull a few hundred real events and check every field in the rule exists with that name.
> 4. For pulled sources, widen the search window past the polling interval.

## Reading the diagrams

Each diagram on this page shows one path from source to search. **Push** means the source or its agent sends events, and **pull** means a collector polls on a schedule. The chips on each hop show which ETL (extract, transform, load) stage happens there, because that tells you where field names change and where events can be lost.

| Stage | What it does | Why a rule cares |
| --- | --- | --- |
| Extract | Reads events from the log, file, socket or API | Nothing is collected unless an input names it |
| Transform | Parses, renames and enriches fields | Decides the field names your pipeline must map to |
| Load | Writes to the index, table or bucket you search | Decides the index or table the rule must target |
| Buffer | Queues events while the next hop is slow or down | Decides whether an outage loses events or delays them |

The push or pull choice has a cost either way. Pulled sources add a delay equal to the polling interval, while pushed sources lose events during an outage unless some hop buffers them.

## Windows audit policy

A default Windows install logs little of what detection needs. Security event 4688 leaves `CommandLine` empty until a second policy is set, and PowerShell event 4104 needs script block logging turned on. Set all three through Group Policy so new hosts get them too, and use the commands below to see the exact settings or to fix a single host.

```powershell [Process creation and PowerShell logging]
# 1. Record process creation (Advanced Audit Policy > Detailed Tracking)
auditpol /set /subcategory:"Process Creation" /success:enable

# 2. Include the command line in 4688 (Administrative Templates >
#    System > Audit Process Creation > Include command line in process creation events)
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1

# 3. Script block logging (event 4104) for Windows PowerShell 5.1
reg add "HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1

# 4. PowerShell 7 reads its own policy key and logs to the PowerShellCore/Operational channel
reg add "HKLM\Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1
```

> [!WARNING] Event 4688 without command lines
> Dashboards look healthy while every rule on `CommandLine` matches nothing, because the events still arrive with an empty field. Open one 4688 event by hand after rollout and check the command line is there.

PowerShell 7 writes 4104 to a different channel, so make sure your agent collects `PowerShellCore/Operational` as well as `Microsoft-Windows-PowerShell/Operational`. Microsoft recommends Protected Event Logging alongside script block logging, because script blocks can contain secrets.

| Sigma log source | Produced by | Must be enabled |
| --- | --- | --- |
| `windows / process_creation` | Sysmon event 1, or Security 4688 | Sysmon, or 4688 with command lines |
| `windows / ps_script` | PowerShell event 4104 | Script block logging, per PowerShell version |
| `windows / security` | The Security channel | The relevant audit subcategories |
| `windows / sysmon` | The Sysmon channel | Sysmon installed with a configuration |

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon used built-in tools such as `ntdsutil` and `netsh`, and the [hunting queries Microsoft published](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) match on command-line arguments alone. Without command lines, none of them fire.

## Sysmon

Event 4688 tells you a process started, and Sysmon tells you a lot more about it. Event 1 adds hashes, the parent command line and `OriginalFileName`, and later event IDs cover network connections, registry changes and named pipes. No SIEM agent installs it for you, though, and it logs nothing useful without a configuration file.

```powershell [Install or update Sysmon]
sysmon.exe -accepteula -i sysmonconfig-export.xml   # first install
sysmon.exe -c sysmonconfig-export.xml               # push a new configuration
```

Few teams write that configuration from scratch. Most start from one of three public ones.

| Configuration | What it is |
| --- | --- |
| [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | The original template. Almost every line is commented, so it doubles as a Sysmon tutorial |
| [Neo23x0/sysmon-config](https://github.com/Neo23x0/sysmon-config) | Florian Roth's fork. It merged the open pull requests of the original and adds coverage such as Cobalt Strike named pipes |
| [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) | One module per technique, merged into a config. Easier to review and maintain |

Treat any of them as a starting point rather than a finished product. Both sysmon-config READMEs say to test on a few hosts first and to exclude your own noise, such as your antivirus. I would start from Florian Roth's fork, run it on a pilot group for a week, and then add exclusions for your backup agent, endpoint detection and response (EDR) sensor and deployment tooling based on what that week shows.

An AI assistant speeds up that tuning a lot. Give it the configuration and a sample of your noisiest events, ask for exclusions that are as narrow as possible (full path plus signer or parent, never a bare process name), and review each one as you would a [filter](/docs/pipelines/filters#filters-for-exclusions). Keep the configuration in Git too, so every exclusion has a reviewer and a reason.

## SIEM agents

Once the events exist on the host, an agent ships them. Each SIEM renames fields at a different hop, so the agent you pick decides which [pipeline](/docs/pipelines) your rules need. The cards below summarise each one, and the SIEM pages cover the details.

<Cards>
<Card title="Splunk forwarders" icon="splunk" href="/docs/splunk">The Universal Forwarder ships raw events, and the add-on extracts fields at search time. Install the Sysmon add-on on the search head too.</Card>
<Card title="Elastic Agent" icon="elastic" href="/docs/elastic#ecs-fields">The ingest pipeline renames fields to ECS, so `Image` becomes `process.executable`.</Card>
<Card title="Microsoft Sentinel" icon="defender" href="/docs/sentinel">The Azure Monitor Agent picks events with XPath in a data collection rule and writes to `SecurityEvent` or `Event`.</Card>
</Cards>

<details>
<summary>Agent paths in detail</summary>

<Flow title="Windows host to Splunk" mode="push" :steps="[
  { label: 'Event log', sub: 'Sysmon, Security', group: 'Windows host' },
  { label: 'Universal Forwarder', sub: 'no parsing', via: 'reads', etl: ['extract', 'buffer'], group: 'Windows host' },
  { label: 'Indexer', sub: 'props and transforms', via: 'TCP 9997', etl: ['transform', 'load'], group: 'Splunk' },
  { label: 'Search head', sub: 'add-on extractions', via: 'search time', etl: ['transform'], accent: true, group: 'Splunk' },
]" />

<Flow title="Windows host to Elasticsearch" mode="push" :steps="[
  { label: 'Event log', sub: 'Sysmon, Security', group: 'Windows host' },
  { label: 'Elastic Agent', sub: 'integration input', via: 'reads', etl: ['extract', 'buffer'], group: 'Windows host' },
  { label: 'Ingest pipeline', sub: 'renames to ECS', via: 'bulk API', etl: ['transform'], group: 'Elasticsearch' },
  { label: 'Data stream', sub: 'logs-windows.*', via: 'writes', etl: ['load'], accent: true, group: 'Elasticsearch' },
]" />

<Flow title="Host to Sentinel" mode="push" :steps="[
  { label: 'Event log', sub: 'Security, Sysmon', group: 'Windows host' },
  { label: 'Azure Monitor Agent', sub: 'data collection rule', via: 'XPath query', etl: ['extract', 'buffer'], group: 'Windows host' },
  { label: 'DCR transformation', sub: 'KQL at ingestion', via: 'HTTPS', etl: ['transform'], group: 'Azure' },
  { label: 'Log Analytics', sub: 'SecurityEvent, Event', via: 'writes', etl: ['load'], accent: true, group: 'Azure' },
]" />

</details>

The agents also differ in what happens when the SIEM is unreachable. Elastic Agent buffers in memory only, because Fleet doesn't let you configure a [disk queue](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md), so if a long outage must not lose events, use Filebeat or Logstash with a disk queue instead.

## Filebeat and Logstash

Filebeat allows only one output, so teams that want both detection in Elasticsearch and cheap retention in a bucket put Logstash in the middle to fan the events out.

<details>
<summary>Diagram: Filebeat to two destinations</summary>

<Flow title="Filebeat to two destinations" mode="push" :steps="[
  { label: 'Filebeat', sub: 'memory or disk queue', etl: ['extract', 'buffer'] },
  { label: 'Logstash', sub: 'filters, persisted queue', via: 'beats 5044', etl: ['transform', 'buffer'] },
  { label: 'Outputs', via: 'two outputs', branches: [
    { label: 'Elasticsearch', sub: 'detection', etl: ['load'], accent: true },
    { label: 'S3 bucket', sub: 'retention', etl: ['load'] },
  ] },
]" />

</details>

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

This layout has two failure modes that catch people out.

- **Missing templates.** Filebeat loads index templates and ingest pipelines only when it talks to Elasticsearch directly. Run `filebeat setup` once against Elasticsearch.
- **One output blocks all.** An S3 outage stops the Elasticsearch output too, and detection with it. Give each output its own queue with the [output isolator pattern](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md).

## Syslog and appliances

Firewalls, proxies, hypervisors and Linux VMs usually send syslog to a central relay, which writes files or forwards to the SIEM. The appliance pushes each message once and rarely retries, so the relay is where you buffer, and the SIEM parser is where field names get decided.

<details>
<summary>Diagram: appliance to SIEM</summary>

<Flow title="Firewall to SIEM" mode="push" :steps="[
  { label: 'Appliance', sub: 'firewall, proxy', etl: ['extract'] },
  { label: 'Syslog relay', sub: 'rsyslog, syslog-ng', via: 'UDP, TCP or TLS', etl: ['buffer'] },
  { label: 'SIEM parser', sub: 'add-on, integration', via: 'forwards', etl: ['transform', 'load'], accent: true },
]" />

</details>

| Transport | Port | On loss or overload | Use it for |
| --- | --- | --- | --- |
| UDP | 514 | Drops packets silently | Appliances that support nothing else, on the same network as the relay |
| TCP | 514 | Back-pressure, so the sender blocks or drops | Trusted internal links |
| TLS over TCP | 6514 | As TCP, plus encryption and authentication | Anything crossing networks or sites |

I'd use TLS for anything that leaves the rack. This rsyslog configuration forwards from a host or relay to the central server over TLS, with a disk-assisted queue that holds events while the server is down and octet-counted framing that keeps multi-line messages in one piece.

```text [/etc/rsyslog.d/60-forward.conf]
global(workDirectory="/var/spool/rsyslog" maxMessageSize="64k")

action(type="omfwd" target="syslog.example.com" port="6514" protocol="tcp"
       StreamDriver="ossl" StreamDriverMode="1"
       StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="syslog.example.com"
       TCP_Framing="octet-counted" template="RSYSLOG_SyslogProtocol23Format"
       queue.type="linkedList" queue.filename="fwd_siem"
       queue.maxDiskSpace="2g" queue.saveOnShutdown="on"
       action.resumeRetryCount="-1")
```

Set `maxMessageSize` on the receiver as well, because rsyslog's default is 8K and anything longer is truncated. Only turn on octet-counted framing when the receiver supports it, since the rsyslog docs say few implementations do.

Even with a good relay, syslog fails in a few recurring ways, and each one leaves a trace you can look for.

- **Dropped UDP.** Gaps show up as missing sequence numbers or a drop in volume during busy hours. Move the appliance to TCP, or put a relay next to it.
- **Truncated messages.** Long proxy URLs and JSON payloads get cut at the size limit, so a rule on the end of the line never matches. Look for events that all end at the same length.
- **Time zones.** The traditional RFC 3164 timestamp has no year and no time zone, so the relay guesses both. Set appliances to UTC, or send RFC 5424, whose timestamp carries the offset. Check with an event you trigger yourself.
- **Wrong format.** A parser built for RFC 5424 mangles RFC 3164 headers and the other way round. Pick one format per input and set it on both ends.
- **Parser drift.** A firmware upgrade changes the message layout and the parser stops extracting fields without any error. Alert when a parsed field goes empty for a source that still sends events.

## API and webhook sources

SaaS apps such as Okta, GitHub and Google Workspace expose audit logs through an API rather than a log file, so a collector either polls the API or receives webhooks from it.

| | Polling | Webhooks |
| --- | --- | --- |
| Delay | Up to one polling interval | Seconds |
| Collector down | Catches up from its checkpoint | Events are lost unless the vendor retries |
| Setup | Outbound only | A public HTTPS endpoint that checks signatures |

Polling is the safer default for audit logs, because the API keeps the history and the collector can catch up after an outage. I'd use webhooks for fast alerting on top, never as the only copy.

Polling is not trouble-free, though, and these are the failures I see most often.

- **Rate limits.** A busy tenant hits the API limit and the collector falls behind. Watch for HTTP 429 in the collector logs, honour `Retry-After`, and give the collector its own API token so other integrations don't eat its quota.
- **Pagination gaps.** Follow the cursor or `next` link the API returns until it runs out. Building pages from timestamps yourself skips or repeats events that share a timestamp.
- **Checkpointing.** Store the last cursor or timestamp after each successful write, never before. On restart, poll with a small overlap and drop duplicates by event ID, such as Okta's `uuid`.
- **Late events.** Some APIs make events visible a little after their timestamp. A five-minute search by event time misses them, so widen the window as [Late events](/docs/splunk#late-events) shows.

Polling intervals vary a lot, so check yours before you set a rule's look-back. Elastic's Okta integration polls every 60 seconds by default and its GitHub audit integration every hour, and Google publishes some Workspace reports hours late.

## Hunting in SaaS logs

Once an identity provider's logs arrive, they are where token theft, multi-factor authentication (MFA) resets and new admin roles show up. SigmaHQ ships rules for Okta's System Log under `rules/identity/okta`, and pySigma backends accept them with `product: okta`. The one below is SigmaHQ's MFA reset rule.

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
  {"_expect": true, "_note": "The helpdesk account removes a user's MFA factor", "eventType": "user.mfa.factor.deactivate", "actor": {"alternateId": "helpdesk@example.com"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice starts a normal sign-in session", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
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

Notice how the collection path decides the field names. Splunk keeps Okta's `eventType`, Elastic renames it to `event.action`, and the Loki tab uses the built-in `loki_okta_system_log` [pipeline](/docs/loki), which expects each event under an `event` key and prefixes every field with `event_`.

If you're new to the Okta System Log, these are the hunts I'd run first. Each one is a SigmaHQ rule.

| Hunt | `eventType` |
| --- | --- |
| New API token | `system.api_token.create` |
| New identity provider, a common persistence trick | `system.idp.lifecycle.create` |
| Admin role granted | `user.account.privilege.grant`, `group.privilege.grant` |
| Sign-in through an anonymising proxy | `user.session.start` with `securityContext.isProxy: 'true'` |

Run them over 90 days before you schedule them. Most hits will be your own admins, and that list of accounts becomes the [filter](/docs/pipelines/filters#filters-for-exclusions) you ship alongside the rules.

## Cloud audit logs

Cloud providers write audit logs to their own service first, and from there you either push them to the SIEM as a stream or write them to a storage bucket that the SIEM reads.

<details>
<summary>Diagram: CloudTrail through a bucket</summary>

<Flow title="CloudTrail to SIEM" mode="pull" :steps="[
  { label: 'CloudTrail', sub: 'management events', etl: ['extract'] },
  { label: 'S3 bucket', sub: 'files every few minutes', via: 'delivers', etl: ['load', 'buffer'] },
  { label: 'SIEM input', sub: 'SQS notification', via: 'polls', etl: ['extract', 'transform'], group: 'SIEM' },
  { label: 'Index or table', sub: 'per-SIEM names', via: 'writes', etl: ['load'], accent: true, group: 'SIEM' },
]" />

</details>

| | Stream (push) | Bucket (pull) |
| --- | --- | --- |
| Examples | Event Hubs, Pub/Sub, Kinesis | S3 with SQS, Cloud Storage, Blob Storage |
| Delay | Seconds | Minutes, as files are batched |
| SIEM down | Lost once the stream's retention runs out | Files wait in the bucket |
| Re-ingest | Only within stream retention | Any time within bucket retention |
| Original copy | None unless you add one | The bucket is the archive |

I would write every cloud audit log to a bucket, even when you also stream it. The bucket is the copy you trust, and the SIEM index becomes a working copy you can rebuild whenever a parser or an input goes wrong.

### Keep the original

That only works if the bucket keeps its files, so set the retention on the bucket and never only in the SIEM. A lifecycle rule moves old files to cheaper storage and deletes them after your retention period, and Object Lock in compliance mode stops anyone, including an attacker with admin rights, deleting files before that date.

```bash [Archive bucket retention]
aws s3api put-bucket-lifecycle-configuration --bucket security-log-archive \
  --lifecycle-configuration '{"Rules":[{"ID":"archive","Status":"Enabled",
    "Filter":{"Prefix":"AWSLogs/"},
    "Transitions":[{"Days":90,"StorageClass":"GLACIER_IR"}],
    "Expiration":{"Days":400}}]}'

# Object Lock needs versioning on the bucket
aws s3api put-object-lock-configuration --bucket security-log-archive \
  --object-lock-configuration '{"ObjectLockEnabled":"Enabled",
    "Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":400}}}'
```

Keep the bucket in a separate logging account that the workload accounts can write to but not delete from.

### Re-ingesting a gap

The bucket earns back its cost the first time ingestion breaks. A broken input, an expired credential or a full queue stops ingestion while files keep arriving in the bucket, so alert on silence for each source and then re-ingest the gap.

1. Find the window from the silence alert, such as 02:00 to 06:30 UTC.
2. List the files for that window. CloudTrail writes them under `AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/`.
3. Point a one-off input at that prefix, or send the object keys to the input's queue again.
4. Drop duplicates by event ID (`eventID` in CloudTrail), because the window edges overlap.
5. Re-run the rules over the window, since scheduled searches have already moved on.

### Example: root console login

CloudTrail records every console sign-in as a [`ConsoleLogin` event](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) and marks root sessions with `userIdentity.type: Root`. The rule is short, but each SIEM stores those fields under different names, which is what the four pipelines below deal with.

```sigma live targets="splunk,esql,kusto,loki" focus="5-9"
title: AWS root console login
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: signin.amazonaws.com
    eventName: ConsoleLogin
    userIdentity.type: Root
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Someone signs in to the AWS console as the root user", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "The IAM user alice signs in to the AWS console", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.10", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "The root user creates an access key with an API call", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23"}
]
```
```yaml pipeline target="splunk" focus="4-7"
name: CloudTrail in Splunk
priority: 100
transformations:
  - id: cloudtrail_sourcetype
    type: add_condition
    conditions:
      sourcetype: aws:cloudtrail
    rule_conditions:
      - type: logsource
        product: aws
        service: cloudtrail
```
```yaml pipeline target="esql" focus="7-9,13-14"
name: CloudTrail in Elastic
priority: 100
transformations:
  - id: cloudtrail_ecs
    type: field_name_mapping
    mapping:
      eventSource: event.provider
      eventName: event.action
      userIdentity.type: aws.cloudtrail.user_identity.type
postprocessing:
  - id: cloudtrail_data_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-aws.cloudtrail-*'
```
```yaml pipeline target="kusto" focus="7-9,14-15"
name: CloudTrail in Sentinel
priority: 100
transformations:
  - id: cloudtrail_columns
    type: field_name_mapping
    mapping:
      eventSource: EventSource
      eventName: EventName
      userIdentity.type: UserIdentityType
postprocessing:
  - id: cloudtrail_table
    type: simple_template
    template: |-
      AWSCloudTrail
      | where {query}
```
```yaml pipeline target="loki" focus="7,11"
name: CloudTrail in Loki
priority: 100
transformations:
  - id: cloudtrail_stream
    type: set_custom_attribute
    attribute: logsource_loki_selection
    value: '{job="aws/cloudtrail"}'
  - id: cloudtrail_json
    type: set_custom_attribute
    attribute: loki_parser
    value: json
```

[Splunk](/docs/splunk)'s AWS add-on keeps CloudTrail's JSON names and needs only the sourcetype. Elastic renames them to ECS, and no built-in Sigma pipeline knows that mapping. [Sentinel](/docs/sentinel) uses the `AWSCloudTrail` table with its own columns, and [Loki](/docs/loki) keeps raw JSON, so its pipeline only picks the stream and parser.

The third event is root API use, which SigmaHQ's [AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml) rule covers instead. This version also matches failed root sign-ins, so add `responseElements.ConsoleLogin: Success` if you only want successes, as [Getting started](/docs/first-rule) does.

> [!NOTE] Check the trail before the rule
> Trails record management events by default. Data events such as S3 object reads cost extra and are off until enabled per trail. Console sign-ins are global service events, so use a multi-region trail.

A stopped trail looks the same as a quiet account, so pair each cloud rule with a silence alert, such as Loki's `absent_over_time({job="aws/cloudtrail"}[15m])`, and with SigmaHQ's [CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml) rule for `StopLogging` and `DeleteTrail`.

## Edge logs

<Flow title="Cloudflare to a bucket or SIEM" mode="push" :steps="[
  { label: 'Cloudflare edge', sub: 'HTTP requests', etl: ['extract'] },
  { label: 'Logpush job', sub: 'fields and filters', via: 'per dataset', etl: ['extract', 'buffer'] },
  { label: 'Destination', via: 'pushes batches', branches: [
    { label: 'R2 or S3 bucket', sub: 'batched files', etl: ['load'] },
    { label: 'Splunk HEC', sub: 'or another SIEM endpoint', etl: ['load'], accent: true },
  ] },
]" />

Edge logs follow the same push pattern. Logpush filters records and pushes them in batches, and field names stay Cloudflare's own, such as `ClientIP`, until your SIEM's integration renames them. If you'd rather enforce at the edge than alert in the SIEM, the [Cloudflare](/docs/edge/cloudflare) page converts rules into WAF rules instead.

> [!FIELD] Microsoft, 2023
> After Storm-0558 read mail in Exchange Online with forged tokens, Microsoft [moved detailed mail access logs](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/) into the standard licence tier. Before that, most tenants had no record of which mail was opened. Check what your licence produces before you write the rule.

## References

- [SigmaHQ: Log source guides](https://github.com/SigmaHQ/sigma/tree/master/documentation/logsource-guides)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elastic integrations source](https://github.com/elastic/integrations/tree/main/packages)
- [Elastic Agent and Beats comparison](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md)
- [Filebeat: Configure the output](https://github.com/elastic/beats/blob/main/docs/reference/filebeat/configuring-output.md)
- [Logstash: Pipeline-to-pipeline communication](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md)
- [AWS CloudTrail: Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [SigmaHQ: AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml)
- [SigmaHQ: AWS CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml)
- [Okta: System Log API](https://developer.okta.com/docs/reference/api/system-log/)
- [Olaf Hartong: sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [Neo23x0: sysmon-config](https://github.com/Neo23x0/sysmon-config)
- [SwiftOnSecurity: sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Microsoft: about_Logging_Windows](https://github.com/MicrosoftDocs/PowerShell-Docs/blob/main/reference/7.4/Microsoft.PowerShell.Core/About/about_Logging_Windows.md)
- [rsyslog: omfwd](https://github.com/rsyslog/rsyslog/blob/main/doc/source/configuration/modules/omfwd.rst)
- [SigmaHQ: Okta rules](https://github.com/SigmaHQ/sigma/tree/master/rules/identity/okta)
- [Microsoft: Expanding cloud logging (2023)](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/)
- [Microsoft: Volt Typhoon living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
