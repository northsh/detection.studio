var e=`---
icon: pipeline
title: Field mapping and normalisation
description: Map rule fields to the names your SIEM stores, fail the build on fields it does not hold, and set per-rule options in processing pipelines.
---


A Sigma rule uses generic field names, and your SIEM stores events under its own. Normalising one into the other is a mapping problem. Each rule also needs an index, a schedule and triage columns before it runs, and a processing pipeline holds all of these as YAML outside the rules. A few pipeline files then convert every rule in the repository and fail the build when a rule doesn't fit your data.

> [!TIP] Do this
> 1. Export your SIEM's field list and have a model draft the \`field_name_mapping\` from it. Review the diff like any other code.
> 2. End every pipeline with \`strict_field_mapping_failure\` and an allow-list of the fields your index holds.
> 3. Put per-rule options in custom fields on the rule, and read them with a \`template\` step.

## Ways a field goes wrong

A rule names a field, and the query runs whether or not the index holds that field with the value the rule expects. Each failure below converts and matches nothing, and each has its own check.

| Failure | Example | Caught by |
| --- | --- | --- |
| Unknown to the mapping | \`CmdLine\` typed for \`CommandLine\` | [Failing on unknown fields](#failing-on-unknown-fields) |
| Mapped, but not in the index | \`process.pe.original_file_name\` from a custom parser | [Allow-listing fields](#allow-listing-fields) and the [missing-fields script](#one-rule-three-schemas) |
| Normalised differently | \`CONTOSO\\svc-deploy\` split into \`user.name\` and \`user.domain\` | [One rule, three schemas](#one-rule-three-schemas) |
| In the index, but empty | 4688 with no command line | The [empty-share search](/docs/data-quality/validation#a-baseline-per-source) |

## Mapping fields

The same field goes by a different name in every schema. [Splunk's CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) calls \`Image\` \`process_path\`, and [Elastic's ECS](https://www.elastic.co/docs/reference/ecs/ecs-process) calls it \`process.executable\`. A pipeline renames fields, adds conditions and wraps the finished query during conversion, so the rule does not need to know. Below, one rule gets a pipeline per SIEM, with CIM names and the \`endpoint\` index for Splunk and ECS names and the Sysmon data stream for Elasticsearch. The [Sigma docs on pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html) cover priorities and every step type, so this page sticks to the ones you will use daily.

<Flow title="Image renamed by one pipeline per SIEM" :steps="[
  { label: 'Sigma rule', kind: 'file', sub: 'Image|endswith', icon: 'rule' },
  { label: 'Processing pipeline', kind: 'file', via: 'field_name_mapping', etl: ['transform'], branches: [
    { label: 'Splunk CIM', kind: 'field', sub: 'process_path', icon: 'splunk' },
    { label: 'Elastic ECS', kind: 'field', sub: 'process.executable', icon: 'elastic' },
    { label: 'Defender XDR', kind: 'field', sub: 'FolderPath', icon: 'defender' },
  ] },
]" />

> [!TASK] Map one more field
> Add \`User: user\` to the Splunk mapping and \`User: user.name\` to the Elasticsearch one, then add \`User|contains: svc_\` to the rule. Both queries should pick up the new field under their own name.

\`\`\`sigma live targets="splunk,esql" focus="6-8"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
level: high
\`\`\`
\`\`\`yaml pipeline target="splunk" focus="5-9,12-14"
name: Splunk CIM processes
priority: 100
transformations:
  - id: cim_processes
    type: field_name_mapping
    mapping:
      Image: process_path
      CommandLine: process
      ParentImage: parent_process_path
  - id: endpoint_index
    type: add_condition
    conditions:
      index: endpoint
    rule_conditions:
      - type: logsource
        category: process_creation
\`\`\`
\`\`\`yaml pipeline target="esql" focus="5-9,12-13"
name: ECS processes
priority: 100
transformations:
  - id: ecs_processes
    type: field_name_mapping
    mapping:
      Image: process.executable
      CommandLine: process.command_line
      ParentImage: process.parent.executable
  - id: sysmon_index
    type: set_state
    key: index
    val: logs-windows.sysmon_operational-*
    rule_conditions:
      - type: logsource
        category: process_creation
\`\`\`

Splunk gets the index as a search term, while ES|QL takes it from pipeline state and puts it in the \`from\` clause. Each step can also carry conditions on the [log source](/docs/coverage/telemetry), a field, a tag or a rule attribute, so a step can apply to some rules and skip others, which is how [settings per rule](#settings-per-rule) work further down. Steps come in three kinds, depending on when they run.

| Step | Runs on | Examples |
| --- | --- | --- |
| \`transformations\` | The rule, before the query exists | \`field_name_mapping\`, \`add_condition\`, \`change_logsource\`, \`replace_string\` |
| \`postprocessing\` | Each finished query | \`simple_template\`, \`embed\`, \`replace\` |
| \`finalizers\` | All queries at once | \`concat\`, \`json\`, \`template\` |

## One rule, three schemas

\`\`\`sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="8-10"
title: certutil downloads a file
id: 6b0d5c1e-2f4a-4c8e-9a71-0d3e5b8c2f10
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: 'urlcache'
    User: 'CONTOSO\\svc-deploy'
  condition: selection
level: medium
\`\`\`

The ES|QL query compares \`user.name\` with \`contoso\\svc-deploy\`, but Elastic's Windows ingest pipeline moves \`CONTOSO\` into \`user.domain\`, so the clause matches no event. \`microsoft_xdr\` splits the same value into \`AccountName\` and \`AccountDomain\`, and Splunk keeps \`User\` only if the Sysmon add-on keeps Sysmon's names.

\`sigma analyze fields\` lists the fields each target's query reads after the pipeline.

\`\`\`text [sigma-cli 4.2 output]
$ sigma analyze fields -t splunk rules/
CommandLine
Image
User
$ sigma analyze fields -t esql -p ecs_windows rules/
\`process.command_line\`
\`process.executable\`
\`user.name\`
$ sigma analyze fields -t kusto -p microsoft_xdr rules/
AccountDomain
AccountName
FolderPath
ProcessCommandLine
\`\`\`

This script prints every rule field that no \`logs-*\` index maps. Run it in CI after each pipeline change and after each agent or integration upgrade.

\`\`\`bash [scripts/missing-fields.sh]
fields=$(sigma analyze fields -t esql -p ecs_windows rules/ 2>/dev/null | tr -d '\`' | sort)
curl -s -H "Authorization: ApiKey $ES_API_KEY" \\
  "$ES_URL/logs-*/_field_caps?fields=$(echo "$fields" | paste -sd, -)" \\
  | jq -r '.fields | keys[]' | sort > mapped.txt
comm -23 <(echo "$fields") mapped.txt
\`\`\`

A mapped field can still be empty on every event, which the [empty-share search](/docs/data-quality/validation#a-baseline-per-source) catches. The [unknown-field guard](#failing-on-unknown-fields) stops a rule with an unmapped field at conversion.

## Mappings from your field list

A mapping written from the vendor's schema goes wrong wherever your parsers differ from it. A rule only matches fields that exist in your SIEM under those exact names. Build the mapping from the fields your data holds. Export them for one log source and turn the list into a pipeline you fill in.

\`\`\`spl [Splunk]
index=sysmon EventCode=1 earliest=-24h
| fieldsummary
| fields field count distinct_count
\`\`\`

\`\`\`bash [Elasticsearch]
curl -s "$ES/logs-windows.sysmon_operational-*/_field_caps?fields=*&filters=-metadata,-parent" \\
  | jq -r '"name: Sysmon fields\\npriority: 100\\ntransformations:\\n  - id: field_map\\n    type: field_name_mapping\\n    mapping:",
      (.fields | keys[] | "      # ?: \\(.)")' > pipelines/sysmon_fields.yml
\`\`\`

The Elasticsearch one-liner writes one commented line per field, such as \`# ?: process.parent.executable\`. Replace \`# ?\` with the Sigma name on the lines you need and delete the rest. Matching \`ParentImage\` to \`process.parent.executable\` is tedious work a model does well. Give it the file, the [Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md) for the category and one finished pipeline.

Tell it to leave out any Sigma field with no match, so a gap fails conversion instead of becoming a guess. Commit the export next to the pipeline. The same list becomes the [allow-list](#allow-listing-fields) further down, and rerunning the export later shows you when the collector configuration changed.

## Failing on unknown fields

A mapping only renames the fields it knows, and pySigma passes every other name through unchanged. Since field names are case-sensitive in most SIEMs, a typo becomes a query that runs and matches nothing. The rule below says \`CmdLine\` instead of \`CommandLine\`, and without a guard the conversion succeeds. The \`strict_field_mapping_failure\` step stops the conversion when a field is neither mapped nor already a target name.

Before reading on, try to make this rule convert.

\`\`\`sigma live targets="splunk" focus="8"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CmdLine|contains: '-urlcache'
  condition: selection
level: high
\`\`\`
\`\`\`yaml pipeline focus="12-13"
name: Splunk CIM fields
priority: 100
transformations:
  - id: cim_processes
    type: field_name_mapping
    mapping:
      Image: process_path
      CommandLine: process
      ParentImage: parent_process_path
      User: user
      ComputerName: dest
  - id: fail_on_unmapped
    type: strict_field_mapping_failure
\`\`\`

The mapping knows \`CommandLine\` but not \`CmdLine\`, so the step refuses. Fix the name in the rule and the query comes back with CIM field names. In CI the same error fails the pull request, which is where you want to find it.

\`\`\`bash
sigma convert -t splunk -p pipelines/splunk_cim.yml rules/
# Error: Error while converting: The following fields are not mapped: CmdLine
\`\`\`

You can run sigma-cli without installing it with \`uvx --from sigma-cli --with pysigma-backend-splunk sigma convert ...\`, or install it with \`pipx install sigma-cli\` followed by \`sigma plugin install splunk\`.

## Allow-listing fields

Strict mapping still trusts the mapping you gave it. That mapping can be right in general and wrong for your data. Elastic's \`ecs_windows\` maps \`OriginalFileName\` to \`process.pe.original_file_name\`, but an index filled by your own parser may not have that field at all. An allow-list built from the [exported field list](#mappings-from-your-field-list) catches this at conversion time.

\`\`\`sigma live targets="esql@ecs_windows" focus="8"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  condition: selection
\`\`\`
\`\`\`yaml pipeline focus="5-20"
name: Fields in our index
priority: 100
transformations:
  - id: only_known_fields
    # Fail the conversion on any detection item that matches both conditions
    type: detection_item_failure
    message: This field is not in logs-windows.sysmon_operational
    field_name_cond_op: and
    field_name_conditions:
      # Every field matches, so every field fails...
      - type: include_fields
        mode: re
        fields: ['.+']
      # ...except the ones your index holds, by their ECS names
      - type: exclude_fields
        mode: re
        fields:
          - '^process\\.(executable|command_line|name|parent\\.executable)$'
          - '^(host|user)\\.name$'
\`\`\`

The pipeline runs after \`ecs_windows\`, so it checks ECS names rather than Sigma ones, and \`include_fields '.+'\` skips keyword-only items, which have no field name. Delete the \`OriginalFileName\` line and the rule converts. The error message is fixed text. Name the index it guards, or the engineer who hits it won't know which list to update.

> [!FIELD] sysmon-modular, 2026
> Which fields exist depends on your collector configuration as much as on your schema. The [sysmon-modular](https://github.com/olafhartong/sysmon-modular) project suggests separate profiles for workstations, servers and domain controllers. Build the allow-list from the profile you deployed.

## Settings per rule

So far the pipeline has treated every rule the same way, but some options belong to one rule. pySigma keeps any top-level key it doesn't know as a custom attribute, and a \`template\` step can read it with Jinja, so a rule can carry options for its SIEM, such as a schedule or a risk score, without a line of Python.

In Splunk, \`max_lag_hours\` says how late this rule's events may arrive (laptops come back after a weekend off the VPN). The template turns it into an index-time window, and the [Splunk guide](/docs/splunk#search-by-index-time) explains why.

\`\`\`sigma live targets="splunk@splunk_windows" focus="5"
title: Certutil download
logsource:
  product: windows
  category: process_creation
max_lag_hours: 72
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
level: high
\`\`\`
\`\`\`yaml pipeline focus="4-5,9-10"
name: Late events
priority: 100
vars:
  max_lag_hours: 24
postprocessing:
  - id: late_events
    type: template
    template: |-
      {%- set lag = rule.custom_attributes.get("max_lag_hours", pipeline.vars.max_lag_hours) -%}
      {%- set window = "earliest=-" ~ lag ~ "h _index_earliest=-15m@m _index_latest=@m " -%}
      {%- if "\\nsearch = " in query -%}
      {{ query | replace("\\nsearch = ", "\\nsearch = " ~ window) }}
      {%- else -%}
      {{ window }}{{ query }}
      {%- endif -%}
\`\`\`

If you edit \`max_lag_hours\` or delete it, the window follows, as the rule's value wins and the pipeline's \`vars\` hold the default.

In ES|QL the same idea uses Sigma's standard \`fields\` key for the triage columns. They arrive already mapped to ECS, and the index comes from the log source. Lag works differently in Elastic. It schedules by arrival time through a rule setting, as [Elastic tuning](/docs/elastic#interval-and-look-back) shows, so it doesn't belong in the query.

\`\`\`sigma live targets="esql@ecs_windows" focus="10-13"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
fields:
  - User
  - ParentImage
  - CommandLine
level: high
\`\`\`
\`\`\`yaml pipeline focus="4-11,14-16"
name: Elastic per rule
priority: 100
transformations:
  - id: sysmon_index
    type: set_state
    key: index
    val: logs-windows.sysmon_operational-*
    rule_conditions:
      - type: logsource
        product: windows
        category: process_creation
postprocessing:
  - id: triage_columns
    type: template
    template: |-
      {{ query }}{% if rule.fields %}
      | keep @timestamp, {{ rule.fields | join(", ") }}{% endif %}
\`\`\`

> [!WARNING] Postprocessing sees the finished output
> In \`-f savedsearches\`, the query a template receives is the whole stanza, which is why the Splunk template edits the \`search = \` line. In Elastic's \`siem_rule\` and \`siem_rule_ndjson\` formats it is a Python dict, and a template turns it into unreadable text. Keep ES|QL templates to the default format, and set Elastic schedules with backend options (\`-O schedule_interval=5 -O loopback_time=4\`).

## Host lists and many-field mappings

Two pipeline features save you from editing rules for site facts. A rule value written \`Computer|expand: '%domain_controllers%'\` is a placeholder. A \`value_placeholders\` step fills it from the pipeline's \`vars\`, so you keep the list of domain controllers in one YAML file. A \`field_name_mapping\` entry whose value is a list turns one Sigma field into an OR across several of yours, which is what you want when the Security log splits a user between \`SubjectUserName\` and \`TargetUserName\` in events such as 4624.

\`\`\`yaml [pipelines/site.yml]
name: Site host lists and user fields
priority: 50
vars:
  domain_controllers:
    - DC01.contoso.com
    - DC02.contoso.com
transformations:
  - id: host_lists
    type: value_placeholders
  - id: user_fields
    type: field_name_mapping
    mapping:
      User:
        - SubjectUserName
        - TargetUserName
\`\`\`

With this pipeline, sigma-cli's Splunk backend turns \`not filter_dc\`, a selection on \`Computer|expand: '%domain_controllers%'\`, into \`NOT (Computer IN ("DC01.contoso.com", "DC02.contoso.com"))\` and \`User: 'CONTOSO\\svc_backup'\` into \`SubjectUserName="CONTOSO\\\\svc_backup" OR TargetUserName="CONTOSO\\\\svc_backup"\`. Convert the same rule without the pipeline and you'll get \`Attempt to convert unhandled placeholder\`, so a rule can't ship with its host list missing.

## Cloud logs per SIEM

Each SIEM stores CloudTrail's fields under different names, so the root sign-in rule from [Your first detection](/docs/first-detection) needs one pipeline per SIEM. Switch tabs to see each one.

\`\`\`sigma live targets="splunk,esql,kusto,loki" focus="5-9"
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
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Someone signs in to the AWS console as the root user", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "The IAM user alice signs in to the AWS console", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.10", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "The root user creates an access key with an API call", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23"}
]
\`\`\`
\`\`\`yaml pipeline target="splunk" focus="4-7"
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
\`\`\`
\`\`\`yaml pipeline target="esql" focus="7-9,13-14"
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
    pattern: '^from \\*'
    replacement: 'from logs-aws.cloudtrail-*'
\`\`\`
\`\`\`yaml pipeline target="kusto" focus="7-9,14-15"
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
\`\`\`
\`\`\`yaml pipeline target="loki" focus="7,11"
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
\`\`\`

[Splunk](/docs/splunk)'s AWS add-on keeps CloudTrail's JSON names and needs only the sourcetype. Elastic renames them to ECS, and no built-in Sigma pipeline knows that mapping. [Sentinel](/docs/sentinel) uses the \`AWSCloudTrail\` table with its own columns, and [Loki](/docs/loki) keeps raw JSON, so its pipeline only picks the stream and parser.

[Log collection](/docs/coverage/telemetry#cloud-audit-logs) covers getting CloudTrail into the SIEM and keeping the original in a bucket.

## Language quirks

A pipeline fixes field names, but it can't change what a converted condition means in the target language, and the converter gives no warning when the meaning shifts. These differences most often turn a correct rule into a silent one.

| Language | Quirk |
| --- | --- |
| [Splunk SPL](/docs/time#late-events) | Field names are case-sensitive, but values are not. A scheduled search filters on \`_time\`, so events that arrive late fall outside its window. |
| [Kusto KQL](/docs/defender) | Used by Sentinel and Defender, and unrelated to Kibana's KQL. \`==\` is case-sensitive and \`=~\` is not. \`has\` uses the term index, while \`contains\` scans every value. The Sigma backend writes \`=~\` and \`contains\`, so converted rules ignore case. |
| [Elastic ES\\|QL, EQL, Lucene](/docs/elastic) | Lucene matches \`keyword\` fields case-sensitively. EQL's \`:\` ignores case, and backend 2.3.0 wraps ES\\|QL fields in \`to_lower\`. |
| [Grafana LogQL](/docs/loki) | The stream selector decides how much data Loki reads. Line filters before the parser are cheap, and label filters after it are not. |
| [SQLite](/docs/sqlite) | \`LIKE\` ignores case for ASCII letters only, so \`É\` and \`é\` differ. |

Each SIEM guide covers its quirks with live examples.

## A folder of rules

With the mapping, the checks and the per-rule settings all in YAML, you can convert the whole repository with one command per SIEM. Every check in the pipelines runs on every rule, and the first failure stops the run with exit code 1 and no output file. If you built the pipeline in the [Studio](/), export the workspace. The export is a ZIP with \`rules/\`, \`pipelines/\` and \`filters/\` laid out the way [Testing and deployment](/docs/detection-as-code/deployment) expects.

\`\`\`bash
sigma check --fail-on-error --fail-on-issues rules/
sigma convert -t splunk -p splunk_windows -p pipelines/splunk.yml -f savedsearches \\
  rules/ -o build/savedsearches.conf
sigma convert -t esql -p ecs_windows -p pipelines/elastic.yml -f siem_rule_ndjson \\
  -O schedule_interval=5 -O loopback_time=4 rules/ -o build/elastic.ndjson
\`\`\`

Each layer catches a mistake the others let through.

| Mistake | Caught by |
| --- | --- |
| A rule with no \`id\`, which Elastic imports as \`"None"\` | \`sigma check\` |
| A field your mapping does not know | \`strict_field_mapping_failure\` in the pipeline |
| A mapped field your index does not hold | The \`detection_item_failure\` allow-list in the pipeline |
| A query that converts and still misses | Test events, in [Testing and deployment](/docs/detection-as-code/deployment) |

> [!DANGER] Convert every rule without \`-s\` first
> \`--skip-unsupported\` reports the failing rules under "Ignored errors", writes the rest and exits 0. The build passes while rules drop out of your SIEM, and the warning goes unread. You should run one conversion of every rule without \`-s\` so a broken rule fails your build, and keep \`-s\` for a status-gated build such as the [production gate](/docs/detection-as-code/rule-packs#build-your-own-gate), where it skips only the rules the gate refused.

## References

- [SigmaHQ: Processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [pySigma: Transformations](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/transformations/__init__.py)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [pySigma: Query templates](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/postprocessing.py)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elasticsearch: Field capabilities API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-field-caps)
- [Splunk: fieldsummary](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Fieldsummary)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [Elastic Common Schema: Process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [SigmaHQ on Medium: Connecting Sigma rule sets to your environment with processing pipelines](https://medium.com/sigma-hq/connecting-sigma-rule-sets-to-your-environment-with-processing-pipelines-4ee1bd577070)
- [Thomas Patzke: Full example pipeline from the processing pipelines post](https://gist.github.com/thomaspatzke/815a492eef8082484a3717e1ab28b395)
- [hack.lu 2024: Operationalization of Sigma rules with processing pipelines](https://pretalx.com/hack-lu-2024/talk/UJAWVW/)
- [AWS CloudTrail: Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
- [SigmaHQ: AWS Root Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml)
- [Elastic Common Schema: user fields](https://www.elastic.co/guide/en/ecs/current/ecs-user.html)
- [Microsoft: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Sysmon: event ID 1, process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation)
`;export{e as default};
//# sourceMappingURL=field-mapping-DGswKyzu.js.map