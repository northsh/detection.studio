---
icon: onboard
title: Log collection
description: Collect Windows, syslog, API, SaaS, cloud and edge logs so rules have events to match, and decide which sources to collect by the techniques they observe.
---

A rule only fires if its events exist, carry the fields it names, and arrive before the search runs. The collection path decides all three before anyone writes a rule. The paths below assume you run the agents, relays and inputs yourself. Cloud-native SIEMs hide some of these hops, but the checks stay the same: the fields, the delay and what happens during an outage.

> [!TIP] Do this first
> 1. Turn on 4688 with command lines and script block logging, then install Sysmon.
> 2. Find your source's path below and note which hop renames the fields.
> 3. Upload a few hundred real events (JSON Lines, CSV or EVTX) to the [Studio](/) next to the rule. It lists every rule field the sample doesn't contain.
> 4. For pulled sources, widen the search window past the polling interval.

## Source guides

Identity and cloud control planes get their own pages, each pairing collection with the hardening controls an attacker turns off first and the events that show it.

| Source | Covers |
| --- | --- |
| [Okta](/docs/sources/okta) | System Log polling and streaming, and alerts on policy, zone and admin changes |
| [Microsoft Entra ID](/docs/sources/entra-id) | Sign-in and audit logs through diagnostic settings, and Conditional Access, PIM and consent changes |
| [Google Workspace](/docs/sources/google-workspace) | Reports API lag, and 2SV, app access, sharing and mail settings |
| [AWS](/docs/sources/aws) | CloudTrail, GuardDuty and flow logs, and the calls that weaken an account's guardrails |
| [GitHub](/docs/sources/github) | Audit log streaming, and 2FA, token, Actions and branch protection changes |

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
| `windows / process_creation` | Sysmon event 1, or Security 4688 | Sysmon, or 4688 with command lines |
| `windows / ps_script` | PowerShell event 4104 | Script block logging, per PowerShell version |
| `windows / security` | The Security channel | The relevant audit subcategories |
| `windows / sysmon` | The Sysmon channel | Sysmon installed with a configuration |

Log size is the setting people forget. Yamato Security, the team behind Hayabusa, estimates that the default Windows audit settings support only about 10 to 20% of Sigma rules. Their README also points out that the classic Security, System and Application logs default to 20 MB and most other channels to 1 MB. If your agent stops for longer than the log takes to wrap, the events it missed are gone. Their [EnableWindowsLogSettings](https://github.com/yamato-security/enablewindowslogsettings) scripts raise the sizes (128 MB or more for most channels) and turn on the audit policy, and you should copy the values into Group Policy rather than run a script per host.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Volt Typhoon used built-in tools such as `ntdsutil` and `netsh`, and the [hunting queries Microsoft published](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) match on command-line arguments alone. Without command lines, none of them fire.

## Sysmon

Event 4688 tells you a process started, and Sysmon tells you a lot more about it. Event 1 adds hashes, the parent command line and `OriginalFileName`, and later event IDs cover network connections, registry changes and named pipes. No SIEM agent installs it for you, though, and it logs nothing useful without a configuration file.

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

Both sysmon-config READMEs say to test on a few hosts first and to exclude your own noise, such as your antivirus. The best start is Florian Roth's fork, run on a pilot group for a week. Then add exclusions for the backup agent, endpoint detection and response (EDR) sensor and deployment tooling based on what that week shows.

A model speeds up that tuning. Give it the configuration and a sample of your noisiest events, ask for exclusions that are as narrow as possible (full path plus signer or parent, not a bare process name), and review each one as you would a [filter](/docs/filtering). Keep the configuration in Git too, so every exclusion has a reviewer and a reason.

## SIEM agents

Once the events exist on the host, an agent ships them. Each SIEM renames fields at a different hop, so the agent you pick decides which [pipeline](/docs/schemas) your rules need.

| Agent | Where fields get their names |
| --- | --- |
| [Splunk Universal Forwarder](/docs/splunk) | Ships raw events, and the add-on extracts fields at search time. Install the Sysmon add-on on the search head too |
| [Elastic Agent](/docs/elastic#ecs-fields) | The ingest pipeline renames fields to ECS, so `Image` becomes `process.executable` |
| [Azure Monitor Agent](/docs/sentinel) | Picks events with XPath in a data collection rule and writes to `SecurityEvent` or `Event` |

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

The agents also differ in what happens when the SIEM is unreachable. Elastic Agent buffers in memory only, because Fleet doesn't let you configure a [disk queue](https://github.com/elastic/docs-content/blob/main/reference/fleet/beats-agent-comparison.md). If a long outage must not lose events, use Filebeat or Logstash with a disk queue instead.

## Filebeat and Logstash

Filebeat allows only one output. Detection in Elasticsearch plus cheap retention in a bucket needs Logstash in the middle to fan the events out.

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

This layout has two failure modes.

- Filebeat loads index templates and ingest pipelines only when it talks to Elasticsearch directly. Run `filebeat setup` once against Elasticsearch.
- An S3 outage stops the Elasticsearch output too, and detection with it. Give each output its own queue with the [output isolator pattern](https://github.com/elastic/logstash/blob/main/docs/reference/pipeline-to-pipeline.md).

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

Syslog fails in a few recurring ways, and each one leaves a trace you can look for.

- **Dropped UDP.** Gaps show up as missing sequence numbers or a drop in volume during busy hours. Move the appliance to TCP, or put a relay next to it.
- **Truncated messages.** Long proxy URLs and JSON payloads get cut at the size limit, so a rule on the end of the line does not match. Look for events that all end at the same length.
- **Time zones.** The traditional RFC 3164 timestamp has no year and no time zone, so the relay guesses both. Set appliances to UTC, or send RFC 5424, whose timestamp carries the offset. Check with an event you trigger yourself, and see [timestamps in the future](/docs/time#timestamps-in-the-future) for what a wrong zone does to scheduled rules.
- **Wrong format.** A parser built for RFC 5424 mangles RFC 3164 headers and the other way round. Pick one format per input and set it on both ends.
- **Parser drift.** A firmware upgrade changes the message layout and the parser stops extracting fields without any error. Alert when a parsed field goes empty for a source that still sends events, with the [empty-share search](/docs/data-quality#a-baseline-per-source).

## API and webhook sources

SaaS apps such as Okta, GitHub and Google Workspace expose audit logs through an API, so a collector either polls the API or receives webhooks from it.

| | Polling | Webhooks |
| --- | --- | --- |
| Delay | Up to one polling interval | Seconds |
| Collector down | Catches up from its checkpoint | Events are lost unless the vendor retries |
| Setup | Outbound only | A public HTTPS endpoint that checks signatures |

Polling is the safer default for audit logs, because the API keeps the history and the collector can catch up after an outage. Add webhooks on top for fast alerting, and keep polling as the copy of record.

Polling has its own common failures.

- **Rate limits.** A busy tenant hits the API limit and the collector falls behind. Watch for HTTP 429 in the collector logs, honour `Retry-After`, and give the collector its own API token so other integrations don't eat its quota.
- **Pagination gaps.** Follow the cursor or `next` link the API returns until it runs out. Building pages from timestamps yourself skips or repeats events that share a timestamp.
- **Checkpointing.** Store the last cursor or timestamp after each successful write, not before. On restart, poll with a small overlap and drop duplicates by event ID, such as Okta's `uuid`.
- **Late events.** Some APIs make events visible a little after their timestamp. A five-minute search by event time misses them, so widen the window as [late events](/docs/time#late-events) shows.

Check the polling interval before you set a rule's look-back. Elastic's Okta integration polls every 60 seconds by default and its GitHub audit integration every hour, and Google publishes some Workspace reports hours late.

## Hunting in SaaS logs

The collection path decides an identity provider's field names. Splunk keeps Okta's `eventType`, Elastic renames it to `event.action`, and Loki's built-in pipeline prefixes every field with `event_`. [Okta System Log hunts](/docs/deeper/saas-hunting) converts SigmaHQ's MFA reset rule for all three and lists the hunts to run first.

## Cloud audit logs

Cloud providers write audit logs to their own service first ([AWS](/docs/sources/aws) has the CloudTrail details), and from there you either push them to the SIEM as a stream or write them to a storage bucket that the SIEM reads.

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

Every cloud audit log belongs in a bucket, even when it is also streamed. The bucket is the copy you trust, and the SIEM index becomes a working copy you can rebuild whenever a parser or an input goes wrong. Each SIEM stores CloudTrail under its own field names, which [cloud logs per SIEM](/docs/schemas#cloud-logs-per-siem) maps for four targets.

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
  { label: 'Cloudflare edge', sub: 'HTTP requests', etl: ['extract'] },
  { label: 'Logpush job', sub: 'fields and filters', via: 'per dataset', etl: ['extract', 'buffer'] },
  { label: 'Destination', via: 'pushes batches', branches: [
    { label: 'R2 or S3 bucket', sub: 'batched files', etl: ['load'] },
    { label: 'Splunk HEC', sub: 'or another SIEM endpoint', etl: ['load'], accent: true },
  ] },
]" />

Edge logs follow the same push pattern. Logpush filters records and pushes them in batches, and field names stay Cloudflare's own, such as `ClientIP`, until your SIEM's integration renames them. To enforce at the edge instead of alerting in the SIEM, the [Cloudflare](/docs/edge/cloudflare) page converts rules into WAF rules.

## Choosing sources by technique

A rule's ATT&CK tag doesn't say whether its log arrives. In the rule set below, 53 of 281 rules read auditd, which the estate doesn't ship. [Measuring coverage](/docs/coverage) counts what the rules catch, and this section counts what the logs can observe.

<Flow :steps="[
  { label: 'rules/', sub: '281 Sigma rules', icon: 'rule' },
  { label: 'sources.yml', sub: 'logs to ATT&CK data components', via: 'logsource' },
  { label: 'reach.py', sub: 'joins enterprise-attack.json', via: 'components', icon: 'target' },
  { label: 'Report', sub: 'techniques seen, rules live', via: 'per tactic', accent: true },
]" />

### Defining an in-house log source

<Flow :steps="[
  { label: 'Backstage', sub: 'admin portal audit log', icon: 'onboard' },
  { label: 'Sigma rule', sub: 'contoso / backstage_audit', via: 'logsource', icon: 'rule' },
  { label: 'Pipeline', sub: 'field names and index', via: 'sigma convert', icon: 'pipeline' },
  { label: 'Query', via: 'per target', branches: [
    { label: 'Splunk', sub: 'index=contoso_audit', icon: 'splunk' },
    { label: 'SQLite', sub: 'a week of the log', icon: 'sqlite' },
  ] },
]" />

| Key | Names | Example values |
| --- | --- | --- |
| `product` | The system, or the organisation for in-house logs | `windows`, `aws`, `contoso` |
| `service` | One log of that system | `security`, `cloudtrail`, `backstage_audit` |
| `category` | One kind of event across products | `process_creation` (Sysmon 1 and Security 4688) |

No key names an index or a table. A value the [taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md) doesn't list works once a [pipeline](/docs/schemas) points it at storage. The rule below catches an administrator creating an admin-scoped token for someone else ([T1098](https://attack.mitre.org/techniques/T1098/)), and `fieldref` drops tokens people create for themselves.

```sigma live targets="splunk" focus="10-21"
title: Admin API token created for another user in Backstage
id: 4b7f2c91-6d3e-4a58-9f1c-2e8a5d0b7c34
status: test
description: An administrator created an admin-scoped API token on behalf of a different user.
author: Contoso detection engineering
date: 2026-12-18
tags:
  - attack.persistence
  - attack.t1098
logsource:
  product: contoso
  service: backstage_audit
  definition: JSON audit log of the Backstage admin portal, one record per admin action
detection:
  selection:
    action: 'api_token.create'
    scopes|contains: 'admin'
    result: 'success'
  filter_self:
    target_user|fieldref: actor
  condition: selection and not filter_self
falsepositives:
  - Helpdesk staff issuing tokens for service accounts during onboarding
level: high
```
```json events
[
  {"_expect": true, "_note": "alice gives bob an admin token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "bob@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": true, "_note": "Helpdesk issues an admin token for a service account", "action": "api_token.create", "actor": "helpdesk-07@contoso.com", "target_user": "svc-billing@contoso.com", "scopes": "admin:read billing:write", "result": "success"},
  {"_expect": false, "_note": "alice creates an admin token for herself", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "alice@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": false, "_note": "carol gets a read-only reporting token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "carol@contoso.com", "scopes": "reports:read", "result": "success"},
  {"_expect": false, "_note": "The portal refuses the token", "action": "api_token.create", "actor": "dave@contoso.com", "target_user": "erin@contoso.com", "scopes": "admin:write", "result": "denied"}
]
```
```yaml pipeline target="splunk" focus="7-9,17-18"
name: Backstage audit log in Splunk
priority: 100
transformations:
  - id: backstage_fields
    type: field_name_mapping
    mapping:
      actor: actor.email
      target_user: target.email
      src_ip: client.ip
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
  - id: backstage_index
    type: add_condition
    conditions:
      index: contoso_audit
      sourcetype: 'contoso:backstage:audit'
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
```

Splunk's `where` comparison is case-sensitive. The rule misses records with a mixed-case email address. Convert it from the repository root, then [hunt a week of the log in SQLite](/docs/sqlite#building-the-case-database) for the values Backstage writes.

```bash
sigma convert -t splunk -p examples/coverage/pipelines/backstage_splunk.yml examples/coverage/rules/
```

> [!TASK] Before reading on
> Change `scopes|contains` to `scopes` above and predict which events stop matching.

### Mapping log sources to data components

<Flow :steps="[
  { label: 'Sysmon event 1', icon: 'windows' },
  { label: 'DC0032', sub: 'Process Creation', via: 'sources.yml' },
  { label: 'Analytic', sub: 'T1059.001 detection strategy', via: 'read by' },
  { label: 'T1059.001', sub: 'PowerShell', via: 'observes', accent: true },
]" />

Since ATT&CK v18 each technique's detection strategy lists analytics, and each analytic lists the [data components](https://attack.mitre.org/datacomponents/) it reads. Listing [DC0038 Application Log Content](https://attack.mitre.org/datacomponents/DC0038/) for Backstage makes T1621 observable through an analytic written for Okta's `MFAChallengeIssued` event. That mapping is wrong unless Backstage logs MFA prompts.

```yaml [examples/coverage/sources.yml]
sources:
  sysmon:
    sigma: {product: windows, category: [process_creation, network_connection, image_load, process_access, file_event, registry_add, registry_set, registry_event]}
    platforms: [Windows]
    components: [DC0032, DC0082, DC0016, DC0035, DC0039, DC0056, DC0063]
  windows_security:
    sigma: {product: windows, service: security}
    platforms: [Windows, Identity Provider]
    components: [DC0067, DC0088, DC0084, DC0014, DC0010, DC0060, DC0001]
  cloudtrail:
    sigma: {product: aws, service: cloudtrail}
    platforms: [IaaS]
    components: [DC0010, DC0014, DC0067, DC0069, DC0076, DC0073, DC0075, DC0083, DC0090]
  backstage_audit:
    sigma: {product: contoso, service: backstage_audit}
    platforms: [SaaS]
    components: [DC0067, DC0010, DC0006, DC0038]
```

### Techniques your logs can observe

```text
Tactic                 Techniques Seen (any) Seen (all)  Rules  One rule
stealth                       151        125         52     21        14
...
credential-access              68         51         21     19         9
...
reconnaissance                 46          0          0      0         0
all techniques                706        486        196    118        67

53 of 281 rules read a log source we don't ingest:
    53  linux/auditd

Without sysmon, 160 techniques go dark: T1005 T1006 T1011.001 T1018 T1020 T1021 T1021.001 T1021.002 ...
...
Without cloudtrail, 10 techniques go dark: T1082 T1087 T1136.003 T1528 T1555.006 T1556.009 T1578.005 T1666 ...
Without backstage_audit, 9 techniques go dark: T1213.004 T1213.005 T1534 T1621 T1684.001 T1687 T1698 T1699 ...
```

A technique is "seen (any)" when an analytic for one of the estate's platforms reads any mapped component. It is "seen (all)" when it covers every one. Download the STIX bundle from [mitre/cti](https://github.com/mitre/cti) and run [`reach.py`](https://github.com/northsh/detection.studio/blob/main/examples/coverage/reach.py) from `examples/coverage/`.

```bash
curl -sO https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
python3 reach.py enterprise-attack.json sources.yml rules/
```

The "go dark" lines price a source outage in techniques. [Data quality](/docs/data-quality) checks that a source listed in `sources.yml` arrives with the fields the rules read.

### Components of one analytic

| Component | Event in the analytic | Mapped in `sources.yml` |
| --- | --- | --- |
| DC0035 Process Access | Sysmon 10 | sysmon |
| DC0032 Process Creation | Sysmon 1 | sysmon |
| DC0039 File Creation | Sysmon 11 | sysmon |
| DC0063 Windows Registry Key Modification | Sysmon 13, 14 | sysmon |
| DC0013 User Account Metadata | Security 4673 | **missing** |

The one Windows analytic for [T1003.001](https://attack.mitre.org/techniques/T1003/001/) maps to these five components, and the missing row makes the strict count call LSASS dumping unobservable although 17 rules match Sysmon event 10. List any technique's components with `jq`.

```bash
jq -r --arg t T1003.001 '(.objects | map({key: .id, value: .}) | from_entries) as $by
  | .objects[] | select(.type == "relationship" and .relationship_type == "detects")
  | select($by[.target_ref].external_references[0].external_id == $t)
  | $by[.source_ref].x_mitre_analytic_refs[]? | $by[.] | .x_mitre_log_source_references[]
  | "\($by[.x_mitre_data_component_ref].external_references[0].external_id)  \(.name)  \(.channel)"' enterprise-attack.json
```

### Scoping the matrix by estate

| Segment | ATT&CK platforms (techniques) | Log sources |
| --- | --- | --- |
| Laptops | Windows (479), macOS (357), Office Suite (79) | Endpoint agent, Sysmon, Microsoft 365 audit |
| Servers | Linux (356), Windows, ESXi (117) | auditd, endpoint agent, vCenter events |
| Cloud | IaaS (104), SaaS (78), Identity Provider (49) | CloudTrail, Backstage, Entra ID |
| Clusters | Containers (48) | Kubernetes audit, runtime sensor |
| Network | Network Devices (100) | Firewall and router syslog |

Measured against all 706 techniques, an estate without ESXi or an office suite can't reach full coverage. ATT&CK also maps T1059.005 Visual Basic to Linux. That entry lowers the score of an Ubuntu database server with no office suite. The counts above come from this command.

```bash
jq -r '.objects[] | select(.type == "attack-pattern" and (.revoked | not) and (.x_mitre_deprecated | not))
  | .x_mitre_platforms[]' enterprise-attack.json | sort | uniq -c | sort -rn
```

A model drafts a reason per technique a segment can't host, a reviewer accepts or rejects it, and the accepted IDs leave that segment's count.

```yaml [examples/coverage/not-applicable.yml]
linux_servers:
  - id: T1059.005   # Visual Basic
    model: "No office suite, so no VBA macros"
    review: accepted
  - id: T1204.002   # Malicious File
    model: "No desktop, so no user opens attachments"
    review: rejected, admins download and run scripts over SSH
```

## References

- [SigmaHQ: Log source guides](https://github.com/SigmaHQ/sigma/tree/master/documentation/logsource-guides)
- [Sigma specification: logsource](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#logsource)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [pySigma processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html)
- [MITRE ATT&CK data components](https://attack.mitre.org/datacomponents/)
- [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/)
- [mitre/cti: enterprise-attack STIX bundle](https://github.com/mitre/cti/tree/master/enterprise-attack)
- [CTID: Sensor Mappings to ATT&CK](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack)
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
