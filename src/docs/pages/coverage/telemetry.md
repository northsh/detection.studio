---
icon: onboard
title: Telemetry requirements
description: Decide which log each detection needs and which fields it reads, then collect Windows, syslog, API, SaaS, cloud and edge logs with those fields intact.
---

You can have a record of PowerShell starting and still be unable to tell what the script did. If you're looking for an encoded command, the command line in Security 4688 or Sysmon event 1 may give you what you need. To read the script content, look for event 4104. Collecting process creation events alone won't bring it in.

Once you've used [Scoping ATT&CK](/docs/coverage/scoping#choosing-sources-by-technique) to choose the source for a technique, follow a sample event from the machine to the query that will read it. Check which fields remain available and how much time passes before they're searchable. Both can change the way you write the rule.

## Source guides

If you're setting up Windows logging or tracing a missing event, start with the Windows guides. For other sources, look up when the source writes each event, which setting controls it and which technique pages use it. The identity and cloud guides also cover the hardening controls an attacker turns off first.

| Source | Covers |
| --- | --- |
| [Windows logging](/docs/sources/windows) | Channels, audit policy, log sizes, Splunk, Elastic Agent and event forwarding settings, and time zones |
| [Domain controller logging](/docs/sources/active-directory) | Directory audit entries, the certificate authority filter and a check per event |
| [Sysmon setup](/docs/sources/windows-endpoint) | Choosing a configuration, what it turns off, and running it beside an endpoint detection and response (EDR) sensor |
| [Other Windows channels](/docs/sources/windows-channels) | System log, PowerShell, Defender, firewall, BITS and LDAP client |
| [Linux and macOS](/docs/sources/linux-macos) | auditd, Sysmon for Linux, syslog, sshd and Endpoint Security |
| [Servers and network](/docs/sources/servers) | Kubernetes, web servers, PostgreSQL, ESXi, vCenter and Zeek |
| [Okta](/docs/sources/okta) | System Log polling and streaming, and alerts on policy, zone and admin changes |
| [Microsoft Entra ID](/docs/sources/entra-id) | Sign-in and audit logs through diagnostic settings, and Conditional Access, PIM and consent changes |
| [Microsoft 365](/docs/sources/microsoft-365) | Unified audit log and Exchange mailbox events |
| [Google Workspace](/docs/sources/google-workspace) | Reports API lag, and 2SV, app access, sharing and mail settings |
| [AWS](/docs/sources/aws) | CloudTrail, GuardDuty and flow logs, and the calls that weaken an account's guardrails |
| [GitHub](/docs/sources/github) | Audit log streaming, and 2FA, token, Actions and branch protection changes |

> [!FIELD] CISA and FBI, 2023
> One log exposed the Storm-0558 intrusion, the Exchange Online `MailItemsAccessed` audit events, which then needed a premium licence. A US agency caught the attacker there, and [Advisory AA23-193A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a) knew of no other log that would have. Check what your licences produce before you count a rule as coverage.

## Reading the path diagrams

To find out which fields survive your own path, upload a few hundred real events (JSON Lines, CSV or EVTX) to the [Studio](/) next to the rule. It lists every rule field the sample doesn't contain.

The ETL (extract, transform, load) chips on each hop show where field names change and where events can be lost. Each diagram below traces one path from source to search. **Push** means the source or its agent sends events, and **pull** means a collector polls on a schedule.

| Stage | Action | Effect on a rule |
| --- | --- | --- |
| Extract | Reads events from the log, file, socket or API | Nothing is collected unless an input names it |
| Transform | Parses, renames and enriches fields | Decides the field names your pipeline must map to |
| Load | Writes to the index, table or bucket you search | Decides the index or table the rule must target |
| Buffer | Queues events while the next hop is slow or down | Decides whether an outage loses events or delays them |

The distinction matters when you set a search window. An event written shortly after a poll can wait a full polling interval before the collector asks for it. With a push source, find out where messages wait during an outage. If nothing buffers them, you may lose those events.

## Windows hosts

A default Windows install writes process creation without command lines and leaves out script blocks and Sysmon events. Its logs are small enough to overwrite themselves during an agent outage.

| Sigma log source | Produced by | Must be enabled |
| --- | --- | --- |
| `windows / process_creation` | Sysmon event 1, or Security 4688 | [Sysmon](/docs/sources/windows-endpoint), or 4688 with [command lines](/docs/sources/windows#audit-policy) |
| [`windows / ps_script`](/docs/sources/windows-channels#powershell-4104-script-blocks) | PowerShell event 4104 | [Script block logging](/docs/sources/windows#audit-policy), per PowerShell version |
| `windows / security` | The Security channel | The relevant [audit subcategories](/docs/sources/windows#audit-policy) |
| `windows / sysmon` | The Sysmon channel | [Sysmon](/docs/sources/windows-endpoint) installed with a configuration |

<Cards>
<Card href="/docs/sources/windows-endpoint">The configuration file, and the categories it can turn off.</Card>
<Card href="/docs/sources/windows">Audit policy, log sizes and the agent settings that lose events.</Card>
</Cards>

## SIEM agents

Each SIEM renames fields at a different hop, so the agent you pick decides which [pipeline](/docs/data-quality/field-mapping) your rules need.

| Agent | Where fields get their names |
| --- | --- |
| [Splunk Universal Forwarder](/docs/splunk) | Ships raw events, and the add-on extracts fields at search time. Install the Sysmon add-on on the search head too |
| [Elastic Agent](/docs/elastic#ecs-fields) | The ingest pipeline renames fields to ECS, so `Image` becomes `process.executable` |
| [Azure Monitor Agent](/docs/sentinel) | Picks events with XPath in a data collection rule and writes to `SecurityEvent` or `Event` |

<details>
<summary>Agent paths in detail</summary>

<Flow title="Windows host to Splunk" mode="push" :steps="[
  { label: 'Event log', kind: 'store', sub: 'Sysmon, Security', group: 'Windows host', icon: 'microsoft' },
  { label: 'Universal Forwarder', kind: 'service', sub: 'no parsing', via: 'reads', etl: ['extract', 'buffer'], group: 'Windows host', icon: 'splunk' },
  { label: 'Indexer', kind: 'service', sub: 'props and transforms', via: 'TCP 9997', etl: ['transform', 'load'], group: 'Splunk', icon: 'splunk' },
  { label: 'Search head', kind: 'service', sub: 'add-on extractions', via: 'search time', etl: ['transform'], accent: true, group: 'Splunk', icon: 'splunk' },
]" />

<Flow title="Windows host to Elasticsearch" mode="push" :steps="[
  { label: 'Event log', kind: 'store', sub: 'Sysmon, Security', group: 'Windows host', icon: 'microsoft' },
  { label: 'Elastic Agent', kind: 'service', sub: 'integration input', via: 'reads', etl: ['extract', 'buffer'], group: 'Windows host', icon: 'elastic' },
  { label: 'Ingest pipeline', kind: 'service', sub: 'renames to ECS', via: 'bulk API', etl: ['transform'], group: 'Elasticsearch', icon: 'elastic' },
  { label: 'Data stream', kind: 'store', sub: 'logs-windows.*', via: 'writes', etl: ['load'], accent: true, group: 'Elasticsearch', icon: 'elastic' },
]" />

<Flow title="Host to Sentinel" mode="push" :steps="[
  { label: 'Event log', kind: 'store', sub: 'Security, Sysmon', group: 'Windows host', icon: 'microsoft' },
  { label: 'Azure Monitor Agent', kind: 'service', sub: 'data collection rule', via: 'XPath query', etl: ['extract', 'buffer'], group: 'Windows host', icon: 'microsoft' },
  { label: 'DCR transformation', kind: 'service', sub: 'KQL at ingestion', via: 'HTTPS', etl: ['transform'], group: 'Azure', icon: 'microsoft' },
  { label: 'Log Analytics', kind: 'store', sub: 'SecurityEvent, Event', via: 'writes', etl: ['load'], accent: true, group: 'Azure', icon: 'microsoft' },
]" />

</details>

Elastic Agent can lose events in a long SIEM outage, as it buffers in memory only. Fleet doesn't let you configure a [disk queue](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md). If a long outage must not lose events, use Filebeat or Logstash with one instead.

## Filebeat and Logstash

Filebeat allows only one output, so detection in Elasticsearch plus cheap retention in a bucket needs Logstash in the middle to fan the events out.

<details>
<summary>Diagram: Filebeat to two destinations</summary>

<Flow title="Filebeat to two destinations" mode="push" :steps="[
  { label: 'Filebeat', kind: 'service', sub: 'memory or disk queue', etl: ['extract', 'buffer'], icon: 'elastic' },
  { label: 'Logstash', kind: 'service', sub: 'filters, persisted queue', via: 'beats 5044', etl: ['transform', 'buffer'], icon: 'elastic' },
  { label: 'Outputs', kind: 'store', via: 'two outputs', branches: [
    { label: 'Elasticsearch', kind: 'store', sub: 'detection', etl: ['load'], accent: true, icon: 'elastic' },
    { label: 'S3 bucket', kind: 'store', sub: 'retention', etl: ['load'], icon: 'aws' },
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

Before you rely on those two copies, check what happens when you remove the direct connection to Elasticsearch and when one of the destinations stops accepting events.

- Filebeat loads index templates and ingest pipelines only when it talks to Elasticsearch directly. Run `filebeat setup` once against Elasticsearch.
- An S3 outage stops the Elasticsearch output too, and detection with it. Give each output its own queue with the [output isolator pattern](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md).

## Syslog and appliances

The central syslog relay is where you buffer, because an appliance pushes each message once and rarely retries. Firewalls, proxies, hypervisors and Linux VMs usually send to it, and it writes files or forwards to the SIEM. The SIEM parser is where field names get decided.

<details>
<summary>Diagram: appliance to SIEM</summary>

<Flow title="Firewall to SIEM" mode="push" :steps="[
  { label: 'Appliance', kind: 'host', sub: 'firewall, proxy', etl: ['extract'] },
  { label: 'Syslog relay', kind: 'service', sub: 'rsyslog, syslog-ng', via: 'UDP, TCP or TLS', etl: ['buffer'] },
  { label: 'SIEM parser', kind: 'service', sub: 'add-on, integration', via: 'forwards', etl: ['transform', 'load'], accent: true },
]" />

</details>

| Transport | Port | On loss or overload | Use it for |
| --- | --- | --- | --- |
| UDP | 514 | Drops packets silently | Appliances that support nothing else, on the same network as the relay |
| TCP | 514 | Back-pressure, so the sender blocks or drops | Trusted internal links |
| TLS over TCP | 6514 | As TCP, plus encryption and authentication | Anything crossing networks or sites |

Send anything that leaves the rack over TLS. This rsyslog configuration forwards from a host or relay to the central server over TLS, with a disk-assisted queue that holds events while the server is down and octet-counted framing that keeps multi-line messages in one piece.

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

Set `maxMessageSize` on the receiver as well, as rsyslog's default is 8K and anything longer is truncated. Only turn on octet-counted framing when the receiver supports it, since the rsyslog docs say few implementations do.

| Failure | Sign | Fix |
| --- | --- | --- |
| Dropped UDP | Missing sequence numbers, or a drop in volume during busy hours | Move the appliance to TCP, or put a relay next to it |
| Truncated messages | Events that all end at the same length, and rules on the end of a long proxy URL or JSON payload that stop matching | Raise the size limit on the sender, the relay and the receiver |
| Time zones | Events hours early or late. RFC 3164 timestamps carry no year and no time zone, so the relay guesses both | Set appliances to UTC, or send RFC 5424, whose timestamp carries the offset. Check with an event you trigger yourself, and see [timestamps in the future](/docs/time#timestamps-in-the-future) |
| Wrong format | Mangled headers, from an RFC 5424 parser reading RFC 3164 or the other way round | Pick one format per input and set it on both ends |
| Parser drift | A parsed field goes empty after a firmware upgrade, with no error | Alert on empty fields for a source that still sends events, with the [empty-share search](/docs/data-quality/validation#a-baseline-per-source) |

## API and webhook sources

Audit logs from SaaS apps such as Okta, GitHub and Google Workspace arrive by polling or by webhook, and the choice decides what a collector outage costs.

| | Polling | Webhooks |
| --- | --- | --- |
| Delay | Up to one polling interval | Seconds |
| Collector down | Catches up from its checkpoint | Events are lost unless the vendor retries |
| Setup | Outbound only | A public HTTPS endpoint that checks signatures |

Polling is the safer default for audit logs, because the API keeps the history and the collector can catch up after an outage. Add webhooks on top for fast alerting, and keep polling as the copy of record.

| Failure | Fix |
| --- | --- |
| Rate limits: a busy tenant hits the API limit and the collector falls behind | Watch for HTTP 429 in the collector logs, honour `Retry-After`, and give the collector its own API token so other integrations don't use up its quota |
| Pagination gaps: pages built from timestamps skip or repeat events that share a timestamp | Follow the cursor or `next` link the API returns until it runs out |
| Checkpointing: a cursor saved before the write loses events after a crash | Store the last cursor after each successful write. On restart, poll with a small overlap and drop duplicates by event ID, such as Okta's `uuid` |
| Late events: some APIs make events visible a little after their timestamp, so a five-minute search by event time misses them | Widen the window as [late events](/docs/time#late-events) shows |

Allow for the time the provider takes to publish an event as well as the time between polls. Elastic's Okta integration polls every 60 seconds by default, while its GitHub audit integration polls once an hour. Some Google Workspace reports are already hours old when Google makes them available. Your rule's look-back needs to cover both delays.

## Hunting in SaaS logs

The collection path decides an identity provider's field names. Splunk keeps Okta's `eventType`, Elastic renames it to `event.action`, and Loki's built-in pipeline prefixes every field with `event_`.

<Cards>
<Card href="/docs/deeper/saas-hunting">SigmaHQ's MFA reset rule for Splunk, Elastic and Loki, and the hunts to run first.</Card>
</Cards>

## Cloud audit logs

Cloud audit logs reach the SIEM as a stream you push, or through a storage bucket that the SIEM reads. The provider writes them to its own service first, and [AWS](/docs/sources/aws) has the CloudTrail details.

<details>
<summary>Diagram: CloudTrail through a bucket</summary>

<Flow title="CloudTrail to SIEM" mode="pull" :steps="[
  { label: 'CloudTrail', kind: 'service', sub: 'management events', etl: ['extract'], icon: 'aws' },
  { label: 'S3 bucket', kind: 'store', sub: 'files every few minutes', via: 'delivers', etl: ['load', 'buffer'], icon: 'aws' },
  { label: 'SIEM input', kind: 'service', sub: 'SQS notification', via: 'polls', etl: ['extract', 'transform'], group: 'SIEM' },
  { label: 'Index or table', kind: 'store', sub: 'per-SIEM names', via: 'writes', etl: ['load'], accent: true, group: 'SIEM' },
]" />

</details>

| | Stream (push) | Bucket (pull) |
| --- | --- | --- |
| Examples | Event Hubs, Pub/Sub, Kinesis | S3 with SQS, Cloud Storage, Blob Storage |
| Delay | Seconds | Minutes, as files are batched |
| SIEM down | Lost once the stream's retention runs out | Files wait in the bucket |
| Re-ingest | Only within stream retention | Any time within bucket retention |
| Original copy | None unless you add one | The bucket is the archive |

Every cloud audit log belongs in a bucket, even when it is also streamed. The bucket is the copy you trust, and the SIEM index becomes a working copy you can rebuild whenever a parser or an input goes wrong. Each SIEM stores CloudTrail under its own field names, which [cloud logs per SIEM](/docs/data-quality/field-mapping#cloud-logs-per-siem) maps for four targets.

### Keep the original

Set the retention on the bucket as well as in the SIEM. A lifecycle rule moves old files to cheaper storage and deletes them after your retention period, and Object Lock in compliance mode stops anyone, including an attacker with admin rights, deleting files before that date.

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

Keep the bucket in a separate logging account that your workload accounts can write to but not delete from.

<Cards>
<Card href="/docs/coverage/log-costs">Which logs can live in the bucket alone, and what that costs a detection.</Card>
</Cards>

### Re-ingesting a gap

If the SIEM stops receiving events, check the bucket before assuming the provider stopped recording them. A broken input, an expired credential or a full queue can interrupt ingestion while the files continue to arrive. Set a silence alert for each source so you can work out which files to load again.

1. Find the window from the silence alert, such as 02:00 to 06:30 UTC.
2. List the files for that window. CloudTrail writes them under `AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/`.
3. Point a one-off input at that prefix, or send the object keys to the input's queue again.
4. Drop duplicates by event ID (`eventID` in CloudTrail), because the window edges overlap.
5. Re-run the rules over the window, since scheduled searches have already moved on.

### Trail settings

Data events such as S3 object reads cost extra and are off until enabled per trail. Trails record management events by default. Console sign-ins are global service events, so use a multi-region trail.

A stopped trail looks the same as a quiet account, so pair each cloud rule with a silence alert. Loki's is `absent_over_time({job="aws/cloudtrail"}[15m])`. Add SigmaHQ's [CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml) rule for `StopLogging` and `DeleteTrail`.

## Edge logs

<Flow title="Cloudflare to a bucket or SIEM" mode="push" :steps="[
  { label: 'Cloudflare edge', kind: 'service', sub: 'HTTP requests', etl: ['extract'], icon: 'cloudflare' },
  { label: 'Logpush job', kind: 'service', sub: 'fields and filters', via: 'per dataset', etl: ['extract', 'buffer'], icon: 'cloudflare' },
  { label: 'Destination', kind: 'store', via: 'pushes batches', branches: [
    { label: 'R2 or S3 bucket', kind: 'store', sub: 'batched files', etl: ['load'], icon: 'cloudflare' },
    { label: 'Splunk HEC', kind: 'service', sub: 'or another SIEM endpoint', etl: ['load'], accent: true, icon: 'splunk' },
  ] },
]" />

Cloudflare's edge logs keep its own field names, such as `ClientIP`, until your SIEM's integration renames them. Logpush filters the records and pushes them in batches.

<Cards>
<Card href="/docs/edge/cloudflare">Convert rules into WAF rules that act at the edge.</Card>
</Cards>

## References

- [SigmaHQ: Log source guides](https://github.com/SigmaHQ/sigma/tree/master/documentation/logsource-guides)
- [Sigma specification: logsource](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#logsource)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [Elastic integrations source](https://github.com/elastic/integrations/tree/main/packages)
- [Elastic Agent and Beats comparison](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md)
- [Filebeat: Configure the output](https://github.com/elastic/beats/blob/main/docs/reference/filebeat/configuring-output.md)
- [Logstash: Pipeline-to-pipeline communication](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md)
- [SigmaHQ: AWS CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml)
- [Okta: System Log API](https://developer.okta.com/docs/reference/api/system-log/)
- [SigmaHQ: Okta rules](https://github.com/SigmaHQ/sigma/tree/master/rules/identity/okta)
- [rsyslog: omfwd](https://github.com/rsyslog/rsyslog/blob/main/doc/source/configuration/modules/omfwd.rst)
- [Microsoft: Expanding cloud logging (2023)](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/)
- [CISA AA23-193A: Enhanced monitoring to detect APT activity targeting Outlook Online](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a)
