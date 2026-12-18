---
icon: pipeline
title: Pipelines
description: Generate field mappings from your SIEM, fail on fields it does not have, and set per-rule options, so hundreds of rules convert with no Python.
badges: ["processing pipelines", "custom attributes", "CI"]
---

A Sigma rule describes the attack in generic field names. Your SIEM stores events under its own names, and each rule needs a schedule, an index and triage columns. A processing pipeline carries all of that as YAML, so the same few files convert every rule in the repository and fail the build when one does not fit. Exclusions for your own tools go in [filters](/docs/pipelines/filters) instead.

> [!TIP] Do this
> 1. Export your SIEM's field list and have a model draft the `field_name_mapping` from it. Review the diff like any other code.
> 2. End every pipeline with `strict_field_mapping_failure` and an allow-list of the fields your index holds.
> 3. Put per-rule options in custom fields on the rule, and read them with a `template` step.

## Mapping fields

[Splunk's CIM](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint) calls `Image` `process_path`, and [Elastic's ECS](https://www.elastic.co/docs/reference/ecs/ecs-process) calls it `process.executable`. A [processing pipeline](https://sigmahq.io/docs/digging-deeper/pipelines.html) renames fields, adds conditions and wraps the finished query during conversion. The one below maps the process fields to CIM and limits process creation rules to the `endpoint` index.

```sigma live targets="splunk" focus="6-8"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
level: high
```
```yaml pipeline focus="5-9,12-14"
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
```

Try adding `User: user` to the mapping, then use `User` in the rule. Each step can carry conditions on the [log source](/docs/sources), a field, a tag or a rule attribute, which is how [settings per rule](#settings-per-rule) work.

| Step | Runs on | Examples |
| --- | --- | --- |
| `transformations` | The rule, before the query exists | `field_name_mapping`, `add_condition`, `change_logsource`, `replace_string` |
| `postprocessing` | Each finished query | `simple_template`, `embed`, `replace` |
| `finalizers` | All queries at once | `concat`, `json`, `template` |

## Pipeline order

Pipelines run by `priority`, lowest first, and steps within a pipeline run top to bottom. Each step sees the rule as the previous step left it, so a condition on `process.executable` only matches after the step that renamed `Image`. Built-in SIEM pipelines usually sit below 100. Use 100 to work on their output, or a lower number to change a field before they map it.

## Mappings from your field list

Most of a mapping pipeline is a lookup table, and you can generate it. Export the field names your SIEM actually holds for one log source, then give a model that list, the [Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md) for the same category and one example pipeline. Matching `ParentImage` to `parent_process_path` is the kind of fuzzy, tedious work models do well.

```spl [Splunk]
index=sysmon EventCode=1 earliest=-24h
| fieldsummary
| fields field count distinct_count
```

```bash [Elasticsearch]
curl -s "$ES/logs-windows.sysmon_operational-*/_field_caps?fields=*&filters=-metadata,-parent" \
  | jq -r '.fields | keys[]'
```

Ask for a `field_name_mapping` that leaves out any Sigma field with no match, so a gap fails conversion instead of guessing. Keep the export in the repository next to the pipeline: the same list becomes the allow-list below, and rerunning the export shows when your collector configuration changed.

## Failing on unknown fields

Field names are case-sensitive in most SIEMs. The rule below says `Commandline` instead of `CommandLine`, and without a guard the conversion succeeds and the query never matches. The `strict_field_mapping_failure` step stops the conversion when a field is neither mapped nor already a target name.

Before reading on, try to make this rule convert.

```sigma live targets="splunk" focus="8"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\certutil.exe'
    Commandline|contains: '-urlcache'
  condition: selection
level: high
```
```yaml pipeline focus="12-13"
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
```

The mapping knows `CommandLine` but not `Commandline`. Fix the spelling in `rule.yml` and the query comes back with CIM field names. In CI the same error fails the pull request.

```bash
sigma convert -t splunk -p pipelines/splunk_cim.yml rules/
# Error: The following fields are not mapped: Commandline
```

## Allow-listing fields

Strict mapping cannot catch a mapping that is right in general and wrong for your data. Elastic's `ecs_windows` maps `OriginalFileName` to `process.pe.original_file_name`, but an index filled by your own parser may not have that field. An allow-list built from the [exported field list](#mappings-from-your-field-list) catches this at conversion time.

```sigma live targets="esql@ecs_windows" focus="8"
title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: CertUtil.exe
  condition: selection
```
```yaml pipeline focus="5-6,13-16"
name: Fields in our index
priority: 100
transformations:
  - id: only_known_fields
    type: detection_item_failure
    message: This field is not in logs-windows.sysmon_operational
    field_name_cond_op: and
    field_name_conditions:
      - type: include_fields
        mode: re
        fields: ['.+']
      - type: exclude_fields
        mode: re
        fields:
          - '^process\.(executable|command_line|name|parent\.executable)$'
          - '^(host|user)\.name$'
```

The pipeline runs after `ecs_windows`, so it checks ECS names. `include_fields '.+'` skips keyword-only items, which have no field name. Delete the `OriginalFileName` line and the rule converts. The message is fixed text, so name the index it guards.

> [!FIELD] sysmon-modular, 2026
> Which fields exist depends on your collector configuration as much as on your schema. The [sysmon-modular](https://github.com/olafhartong/sysmon-modular) project suggests separate profiles for workstations, servers and domain controllers. Build the allow-list from the profile you deployed.

## Settings per rule

pySigma keeps any top-level key it does not know as a custom attribute, and a `template` step can read it with Jinja. That lets a rule carry options for its SIEM without a line of Python. Below, `max_lag_hours` says how late this rule's events may arrive (laptops come back after a weekend off the VPN), and Sigma's standard `fields` lists the triage columns.

```sigma live targets="splunk@splunk_windows,esql@ecs_windows" focus="5,10-13"
title: Certutil download
logsource:
  product: windows
  category: process_creation
max_lag_hours: 72
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
fields:
  - User
  - ParentImage
  - CommandLine
level: high
```
```yaml pipeline target="splunk" focus="5,10-11"
name: Late events
priority: 100
allowed_backends: [splunk]
vars:
  max_lag_hours: 24
postprocessing:
  - id: late_events
    type: template
    template: |-
      {%- set lag = rule.custom_attributes.get("max_lag_hours", pipeline.vars.max_lag_hours) -%}
      {%- set window = "earliest=-" ~ lag ~ "h _index_earliest=-15m@m _index_latest=@m " -%}
      {%- if "\nsearch = " in query -%}
      {{ query | replace("\nsearch = ", "\nsearch = " ~ window) }}
      {%- else -%}
      {{ window }}{{ query }}
      {%- endif -%}
```
```yaml pipeline target="esql" focus="4-11,14-16"
name: Elastic per rule
priority: 100
allowed_backends: [esql]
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
```

Edit `max_lag_hours` or delete it, and the Splunk window follows: the rule's value wins and the pipeline's `vars` hold the default. The [Splunk guide](/docs/splunk#search-by-index-time) explains why the window is `_index_earliest`. In ES|QL the `fields` arrive already mapped to ECS, and the index comes from the log source. Elastic schedules by arrival time through a rule setting, as [Elastic tuning](/docs/elastic/tuning#interval-and-look-back) shows, so the lag belongs there.

> [!WARNING] Postprocessing sees the finished output
> In `-f savedsearches`, the query a template receives is the whole stanza, which is why the Splunk template edits the `search = ` line. In Elastic's `siem_rule` and `siem_rule_ndjson` formats it is a Python dict, and a template turns it into unreadable text. Keep ES|QL templates to the default format, and set Elastic schedules with backend options (`-O schedule_interval=5 -O loopback_time=4`).

## A folder of rules

With the mapping, the checks and the per-rule settings in YAML, converting the whole repository is one command per SIEM. Every check in the pipelines runs on every rule, and the first failure stops the run with exit code 1 and no output file.

```bash
sigma check --fail-on-error --fail-on-issues rules/
sigma convert -t splunk -p splunk_windows -p pipelines/splunk.yml -f savedsearches \
  rules/ -o build/savedsearches.conf
sigma convert -t esql -p ecs_windows -p pipelines/elastic.yml -f siem_rule_ndjson \
  -O schedule_interval=5 -O loopback_time=4 rules/ -o build/elastic.ndjson
```

| Check | Where it lives | Catches |
| --- | --- | --- |
| `sigma check` | The CLI | Missing `id`, which Elastic imports as `"None"` for every rule |
| `strict_field_mapping_failure` | The pipeline | A field your mapping does not know |
| `detection_item_failure` allow-list | The pipeline | A mapped field your index does not hold |
| Test events and engines | [Testing in CI](/docs/ci) | A query that converts and still misses |

> [!DANGER] Do not convert with `-s` in CI
> `--skip-unsupported` reports the failing rules under "Ignored errors", writes the rest and exits 0. The build passes while rules silently drop out of your SIEM.

## References

- [SigmaHQ: Processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [pySigma: Transformations](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/transformations/__init__.py)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [pySigma: Query templates](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/postprocessing.py)
- [Sigma taxonomy appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [Elasticsearch: Field capabilities API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-field-caps)
- [Splunk: fieldsummary](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Fieldsummary)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [Elastic Common Schema: Process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular)
