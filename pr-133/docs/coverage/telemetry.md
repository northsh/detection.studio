# Telemetry requirements

> Decide which log each detection needs and which fields it reads, then collect Windows, syslog, API, SaaS, cloud and edge logs with those fields intact.

Source: https://detection.studio/docs/coverage/telemetry

Every detection depends on one log, a few fields in it and a delay it can tolerate. A rule for encoded PowerShell needs the command line in Security 4688 or Sysmon event 1, while a rule on script content needs 4104, which no process creation log carries. Write down the log, the fields and the delay for each detection before writing its logic. The collection path decides all three. [Scoping ATT&CK](https://detection.studio/docs/coverage/scoping#choosing-sources-by-technique) maps techniques to the sources that observe them.

> [!TIP] Do this first
> 1. Turn on 4688 with command lines and script block logging, then install Sysmon.
> 2. Find your source's path below and note which hop renames the fields.
> 3. Upload a few hundred real events (JSON Lines, CSV or EVTX) to the [Studio](https://detection.studio/) next to the rule. It lists every rule field the sample doesn't contain.
> 4. For pulled sources, widen the search window past the polling interval.

## Source guides

Each page below says exactly when a log's events are written, when they are missing and which setting controls them, and lists the technique pages whose rules read them. The identity and cloud pages add the hardening controls an attacker turns off first.

| Source | Covers |
| --- | --- |
| [Windows Security log](https://detection.studio/docs/sources/windows-security) | Logons, scheduled tasks, share access, clock changes and filtering platform events |
| [Domain controller events](https://detection.studio/docs/sources/active-directory) | Kerberos, NTLM, directory objects and issued certificates |
| [Sysmon and EDR events](https://detection.studio/docs/sources/windows-endpoint) | Sysmon or endpoint detection and response (EDR) events for processes, network, files, registry, pipes and WMI |
| [Other Windows channels](https://detection.studio/docs/sources/windows-channels) | System log, PowerShell, Defender, firewall, BITS and LDAP client |
| [Linux and macOS](https://detection.studio/docs/sources/linux-macos) | auditd, Sysmon for Linux, syslog, sshd and Endpoint Security |
| [Servers and network](https://detection.studio/docs/sources/servers) | Kubernetes, web servers, PostgreSQL, ESXi, vCenter and Zeek |
| [Okta](https://detection.studio/docs/sources/okta) | System Log polling and streaming, and alerts on policy, zone and admin changes |
| [Microsoft Entra ID](https://detection.studio/docs/sources/entra-id) | Sign-in and audit logs through diagnostic settings, and Conditional Access, PIM and consent changes |
| [Microsoft 365](https://detection.studio/docs/sources/microsoft-365) | Unified audit log and Exchange mailbox events |
| [Google Workspace](https://detection.studio/docs/sources/google-workspace) | Reports API lag, and 2SV, app access, sharing and mail settings |
| [AWS](https://detection.studio/docs/sources/aws) | CloudTrail, GuardDuty and flow logs, and the calls that weaken an account's guardrails |
| [GitHub](https://detection.studio/docs/sources/github) | Audit log streaming, and 2FA, token, Actions and branch protection changes |

> [!FIELD] CISA and FBI, 2023
> In the Storm-0558 intrusion, a US agency caught the attacker through Exchange Online `MailItemsAccessed` audit events, which then needed a premium licence, and [Advisory AA23-193A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a) knew of no other log that would have caught it. Check what your licences produce before you count a rule as coverage.

## Reading the path diagrams

Each diagram below traces one path from source to search. **Push** means the source or its agent sends events, and **pull** means a collector polls on a schedule. The chips on each hop show which ETL (extract, transform, load) stage happens there, because that tells you where field names change and where events can be lost.

| Stage | Action | Effect on a rule |
| --- | --- | --- |
| Extract | Reads events from the log, file, socket or API | Nothing is collected unless an input names it |
| Transform | Parses, renames and enriches fields | Decides the field names your pipeline must map to |
| Load | Writes to the index, table or bucket you search | Decides the index or table the rule must target |
| Buffer | Queues events while the next hop is slow or down | Decides whether an outage loses events or delays them |

Pulled sources add a delay equal to the polling interval. Pushed sources lose events during an outage unless some hop buffers them.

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
| [`windows / process_creation`](https://detection.studio/docs/sources/windows-endpoint#process-creation) | Sysmon event 1, or Security 4688 | Sysmon, or 4688 with command lines |
| [`windows / ps_script`](https://detection.studio/docs/sources/windows-channels#powershell-4104-script-blocks) | PowerShell event 4104 | Script block logging, per PowerShell version |
| [`windows / security`](https://detection.studio/docs/sources/windows-security) | The Security channel | The relevant audit subcategories |
| [`windows / sysmon`](https://detection.studio/docs/sources/windows-endpoint) | The Sysmon channel | Sysmon installed with a configuration |

The default logs are also small. Yamato Security, the team behind Hayabusa, estimates that the default Windows audit settings support only about 10 to 20% of Sigma rules. Their README also points out that the classic Security, System and Application logs default to 20 MB and most other channels to 1 MB. If your agent stops for longer than the log takes to wrap, the events it missed are gone. Their [EnableWindowsLogSettings](https://github.com/yamato-security/enablewindowslogsettings) scripts raise the sizes (128 MB or more for most channels) and turn on the audit policy, and you should copy the values into Group Policy rather than run a script per host.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon used built-in tools such as `ntdsutil` and `netsh`, and the [hunting queries Microsoft published](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) match on command-line arguments alone. Without command lines, none of them fire.

## Sysmon

Sysmon event 1 adds to 4688 the file hashes, the parent command line and `OriginalFileName`, and later event IDs cover network connections, registry changes and named pipes. No SIEM agent installs it for you, though, and it logs nothing useful without a configuration file.

```powershell [Install or update Sysmon]
sysmon.exe -accepteula -i sysmonconfig-export.xml   # first install
sysmon.exe -c sysmonconfig-export.xml               # push a new configuration
```

Start from one of three public configurations.

| Configuration | Description |
| --- | --- |
| [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | The original template. Almost every line is commented, so it doubles as a Sysmon tutorial |
| [Neo23x0/sysmon-config](https://github.com/Neo23x0/sysmon-config) | Florian Roth's fork. It merged the open pull requests of the original and adds coverage such as Cobalt Strike named pipes |
| [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular) | One module per technique, merged into a config. Easier to review and maintain |

Both sysmon-config READMEs say to test on a few hosts first and to exclude your own noise, such as your antivirus. The best start is Florian Roth's fork, run on a pilot group for a week. Then add exclusions for the backup agent, EDR sensor and deployment tooling based on what that week shows.

A model speeds up that tuning. Give it the configuration and a sample of your noisiest events, ask for exclusions that are as narrow as possible (full path plus signer or parent, not a bare process name), and review each one as you would a [filter](https://detection.studio/docs/filtering). Keep the configuration in Git too, so every exclusion has a reviewer and a reason.

## SIEM agents

Each SIEM renames fields at a different hop, so the agent you pick decides which [pipeline](https://detection.studio/docs/data-quality/field-mapping) your rules need.

| Agent | Where fields get their names |
| --- | --- |
| [Splunk Universal Forwarder](https://detection.studio/docs/splunk) | Ships raw events, and the add-on extracts fields at search time. Install the Sysmon add-on on the search head too |
| [Elastic Agent](https://detection.studio/docs/elastic#ecs-fields) | The ingest pipeline renames fields to ECS, so `Image` becomes `process.executable` |
| [Azure Monitor Agent](https://detection.studio/docs/sentinel) | Picks events with XPath in a data collection rule and writes to `SecurityEvent` or `Event` |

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

The agents also differ in what happens when the SIEM is unreachable. Elastic Agent buffers in memory only, because Fleet doesn't let you configure a [disk queue](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md). If a long outage must not lose events, use Filebeat or Logstash with a disk queue instead.

## Filebeat and Logstash

Filebeat allows only one output. Detection in Elasticsearch plus cheap retention in a bucket needs Logstash in the middle to fan the events out.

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

This layout has two failure modes.

- Filebeat loads index templates and ingest pipelines only when it talks to Elasticsearch directly. Run `filebeat setup` once against Elasticsearch.
- An S3 outage stops the Elasticsearch output too, and detection with it. Give each output its own queue with the [output isolator pattern](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md).

## Syslog and appliances

Firewalls, proxies, hypervisors and Linux VMs usually send syslog to a central relay, which writes files or forwards to the SIEM. The appliance pushes each message once and rarely retries, so the relay is where you buffer, and the SIEM parser is where field names get decided.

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
| Time zones | Events hours early or late. RFC 3164 timestamps carry no year and no time zone, so the relay guesses both | Set appliances to UTC, or send RFC 5424, whose timestamp carries the offset. Check with an event you trigger yourself, and see [timestamps in the future](https://detection.studio/docs/time#timestamps-in-the-future) |
| Wrong format | Mangled headers, from an RFC 5424 parser reading RFC 3164 or the other way round | Pick one format per input and set it on both ends |
| Parser drift | A parsed field goes empty after a firmware upgrade, with no error | Alert on empty fields for a source that still sends events, with the [empty-share search](https://detection.studio/docs/data-quality/validation#a-baseline-per-source) |

## API and webhook sources

SaaS apps such as Okta, GitHub and Google Workspace expose audit logs through an API, so a collector either polls the API or receives webhooks from it.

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
| Late events: some APIs make events visible a little after their timestamp, so a five-minute search by event time misses them | Widen the window as [late events](https://detection.studio/docs/time#late-events) shows |

Check the polling interval before you set a rule's look-back. Elastic's Okta integration polls every 60 seconds by default and its GitHub audit integration every hour, and Google publishes some Workspace reports hours late.

## Hunting in SaaS logs

The collection path decides an identity provider's field names. Splunk keeps Okta's `eventType`, Elastic renames it to `event.action`, and Loki's built-in pipeline prefixes every field with `event_`. [Okta System Log hunts](https://detection.studio/docs/deeper/saas-hunting) converts SigmaHQ's MFA reset rule for all three and lists the hunts to run first.

## Cloud audit logs

Cloud providers write audit logs to their own service first ([AWS](https://detection.studio/docs/sources/aws) has the CloudTrail details), and from there you either push them to the SIEM as a stream or write them to a storage bucket that the SIEM reads.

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

Every cloud audit log belongs in a bucket, even when it is also streamed. The bucket is the copy you trust, and the SIEM index becomes a working copy you can rebuild whenever a parser or an input goes wrong. Each SIEM stores CloudTrail under its own field names, which [cloud logs per SIEM](https://detection.studio/docs/data-quality/field-mapping#cloud-logs-per-siem) maps for four targets.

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

### Re-ingesting a gap

A broken input, an expired credential or a full queue stops ingestion while files keep arriving in the bucket. Alert on silence for each source, then re-ingest the gap.

1. Find the window from the silence alert, such as 02:00 to 06:30 UTC.
2. List the files for that window. CloudTrail writes them under `AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/`.
3. Point a one-off input at that prefix, or send the object keys to the input's queue again.
4. Drop duplicates by event ID (`eventID` in CloudTrail), because the window edges overlap.
5. Re-run the rules over the window, since scheduled searches have already moved on.

### Trail settings

Trails record management events by default. Data events such as S3 object reads cost extra and are off until enabled per trail. Console sign-ins are global service events, so use a multi-region trail.

A stopped trail looks the same as a quiet account, so pair each cloud rule with a silence alert, such as Loki's `absent_over_time({job="aws/cloudtrail"}[15m])`, and with SigmaHQ's [CloudTrail Important Change](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml) rule for `StopLogging` and `DeleteTrail`.

## Edge logs

<Flow title="Cloudflare to a bucket or SIEM" mode="push" :steps="[
  { label: 'Cloudflare edge', kind: 'service', sub: 'HTTP requests', etl: ['extract'], icon: 'cloudflare' },
  { label: 'Logpush job', kind: 'service', sub: 'fields and filters', via: 'per dataset', etl: ['extract', 'buffer'], icon: 'cloudflare' },
  { label: 'Destination', kind: 'store', via: 'pushes batches', branches: [
    { label: 'R2 or S3 bucket', kind: 'store', sub: 'batched files', etl: ['load'], icon: 'cloudflare' },
    { label: 'Splunk HEC', kind: 'service', sub: 'or another SIEM endpoint', etl: ['load'], accent: true, icon: 'splunk' },
  ] },
]" />

Edge logs follow the same push pattern. Logpush filters records and pushes them in batches, and field names stay Cloudflare's own, such as `ClientIP`, until your SIEM's integration renames them. To enforce at the edge instead of alerting in the SIEM, the [Cloudflare](https://detection.studio/docs/edge/cloudflare) page converts rules into WAF rules.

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
- [Olaf Hartong: sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [Neo23x0: sysmon-config](https://github.com/Neo23x0/sysmon-config)
- [SwiftOnSecurity: sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Microsoft: about_Logging_Windows](https://github.com/MicrosoftDocs/PowerShell-Docs/blob/main/reference/7.4/Microsoft.PowerShell.Core/About/about_Logging_Windows.md)
- [rsyslog: omfwd](https://github.com/rsyslog/rsyslog/blob/main/doc/source/configuration/modules/omfwd.rst)
- [Microsoft: Expanding cloud logging (2023)](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/)
- [Yamato Security: EnableWindowsLogSettings](https://github.com/yamato-security/enablewindowslogsettings)
- [NSA Cybersecurity: Event Forwarding Guidance](https://github.com/nsacyber/Event-Forwarding-Guidance)
- [ASD's ACSC: Windows event logging and forwarding](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/windows-event-logging-and-forwarding)
- [Palantir: Windows Event Forwarding for network defense](https://medium.com/%40palantir/windows-event-forwarding-for-network-defense-cb208d5ff86f)
- [Microsoft: Volt Typhoon living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [CISA AA23-193A: Enhanced monitoring to detect APT activity targeting Outlook Online](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a)
