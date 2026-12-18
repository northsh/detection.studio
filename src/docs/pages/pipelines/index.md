---
icon: pipeline
title: Pipelines and filters
description: Map rule fields to your schema, keep exclusions in filter files and scope rules to hosts.
badges: ["processing pipelines", "filters", "scope"]
---

A Sigma rule describes the attack in generic field names. Your SIEM stores events under its own names, your environment has tools that look like attackers, and some rules only matter on a few hosts. Pipelines and filters carry that knowledge, so the rule itself stays the same everywhere.

> [!TIP] Do this
> 1. Write one pipeline per SIEM that maps fields and ends with `strict_field_mapping_failure`.
> 2. Keep exclusions in `filters/`, one file per noisy tool, and convert with `sigma convert -t splunk -p pipelines/splunk_cim.yml --filter filters/ rules/`.
> 3. Put each fact in the right layer: the attack in the rule, your environment in a filter, your SIEM in a pipeline.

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

Try adding `User: user` to the mapping, then use `User` in the rule. Each step can carry conditions on the [log source](/docs/sources), a field, a tag or a rule attribute, which is how [scoping to hosts](#scoping-to-hosts) works.

| Step | Runs on | Examples |
| --- | --- | --- |
| `transformations` | The rule, before the query exists | `field_name_mapping`, `add_condition`, `change_logsource`, `replace_string` |
| `postprocessing` | Each finished query | `simple_template`, `embed`, `replace` |
| `finalizers` | All queries at once | `concat`, `json`, `template` |

## Pipeline order

Pipelines run by `priority`, lowest first, and steps within a pipeline run top to bottom. Each step sees the rule as the previous step left it, so a condition on `process.executable` only matches after the step that renamed `Image`. Built-in SIEM pipelines usually sit below 100. Use 100 to work on their output, or a lower number to change a field before they map it.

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

Strict mapping cannot catch a mapping that is right in general and wrong for your data. Elastic's `ecs_windows` maps `OriginalFileName` to `process.pe.original_file_name`, but an index filled by your own parser may not have that field. An allow-list of the fields your index holds catches this at conversion time.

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

## Filters for exclusions

Asset inventory agents, scanners and deployment tools trip several rules each. Copying the exclusion into every rule breaks upstream updates and drifts between copies. A [Sigma filter](https://sigmahq.io/docs/meta/filters.html) is a separate file that lists rule IDs, and the converter adds its condition with `and` to each listed rule whose log source matches.

Here an inventory agent runs `net group "domain admins"` nightly as a service account. The filter needs both the parent and the account, because an attacker can reproduce either one alone.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="2"
title: Domain admin group enumeration
id: 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\net.exe'
      - '\net1.exe'
  selection_cli:
    CommandLine|contains|all:
      - ' group '
      - 'domain admins'
  condition: all of selection_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker in jsmith's session lists the Domain Admins group", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\jsmith", "CommandLine": "net group \"domain admins\" /domain"},
  {"_expect": false, "_note": "The inventory agent queries Domain Admins under its service account", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "net group \"Domain Admins\" /domain"},
  {"_expect": true, "_note": "An attacker uses the stolen inventory service account from a cmd prompt", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "net group \"domain admins\" /domain"}
]
```
```yaml filter focus="6-11"
title: Asset inventory runs discovery commands
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
    User: 'CONTOSO\svc_inventory'
  condition: not selection
```

The query ends in a `NOT (...)` clause. The third event is an attacker with the stolen service account password, running from their own shell, and it still alerts.

> [!FIELD] Mandiant, 2020
> In the SolarWinds intrusion, the actor named its servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor). An exclusion on one field an attacker controls, such as a host or account name, is the first thing that kind of actor copies.

## Wrong IDs fail silently

The agent also runs `nltest /domain_trusts`, which trips a second rule. The filter is the same file as above. Before reading on, try to make both events pass.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="2"
title: Domain trust discovery with nltest
id: 8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\nltest.exe'
    CommandLine|contains|windash:
      - '/domain_trusts'
      - '/dclist:'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker in jsmith's session lists every domain trust with nltest", "Image": "C:\\Windows\\System32\\nltest.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\jsmith", "CommandLine": "nltest /domain_trusts /all_trusts"},
  {"_expect": false, "_note": "The inventory agent lists domain trusts under its service account", "Image": "C:\\Windows\\System32\\nltest.exe", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "nltest /domain_trusts"}
]
```
```yaml filter focus="6-7"
title: Asset inventory runs discovery commands
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
    User: 'CONTOSO\svc_inventory'
  condition: not selection
```

The query has no `NOT` clause, because this rule's `id` is not in the filter's `rules` list. Add `8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d` in the filter tab and both events pass. A misspelled or deleted ID raises no error, so keep the rule title as a comment next to each one.

## Checking filter IDs

This script collects every rule `id` and fails if a filter lists one that does not exist. It needs Python and PyYAML.

```python [scripts/check_filters.py]
import pathlib, sys, yaml

ids = set()
for path in pathlib.Path("rules").rglob("*.yml"):
    for doc in yaml.safe_load_all(path.read_text()):
        if doc and "id" in doc:
            ids.add(doc["id"])

missing = []
for path in pathlib.Path("filters").rglob("*.yml"):
    for doc in yaml.safe_load_all(path.read_text()):
        for ref in (doc or {}).get("filter", {}).get("rules", []):
            if ref not in ids:
                missing.append(f"{path}: {ref}")

if missing:
    print("Filters reference rules that do not exist:", *missing, sep="\n  ")
    sys.exit(1)
```

It runs as a step of the [CI workflow](/docs/ci).

## Scoping to hosts

A new scheduled task on a domain controller deserves a look, and the same event on a laptop is routine. The rule's [`scope`](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#scope) says which machines it is for, and a pipeline says how to find them in your SIEM.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="2-3"
title: Scheduled task created
scope:
  - domain_controller
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '/create'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A domain controller gets a new SYSTEM task that runs at startup", "ComputerName": "DC01.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /create /tn Updater /tr C:\\ProgramData\\u.exe /sc onstart /ru SYSTEM"},
  {"_expect": false, "_note": "A workstation gets the same startup task, outside the rule's scope", "ComputerName": "WS-114.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /create /tn Updater /tr C:\\ProgramData\\u.exe /sc onstart /ru SYSTEM"},
  {"_expect": false, "_note": "A domain controller lists its scheduled tasks without creating one", "ComputerName": "DC02.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /query /fo LIST"}
]
```
```yaml pipeline focus="5-12"
name: Domain controllers
priority: 10
transformations:
  - id: scope_domain_controllers
    type: add_condition
    conditions:
      ComputerName: 'DC*'
    rule_conditions:
      - type: rule_attribute
        attribute: scope
        op: in
        value: domain_controller
```
```yaml pipeline target="splunk" focus="7"
name: Host field
priority: 11
transformations:
  - id: host_field
    type: field_name_mapping
    mapping:
      ComputerName: host
```
```yaml pipeline target="esql" focus="7"
name: Host field
priority: 11
transformations:
  - id: host_field
    type: field_name_mapping
    mapping:
      ComputerName: host.name
```
```yaml pipeline target="kusto" focus="7"
name: Host field
priority: 11
transformations:
  - id: host_field
    type: field_name_mapping
    mapping:
      ComputerName: DeviceName
```

The scope pipeline at priority 10 adds `ComputerName: 'DC*'` to rules whose `scope` holds `domain_controller`, and leaves other rules alone. The host pipeline at 11 renames `ComputerName` for each SIEM. Switch the target to see `host`, `host.name` and `DeviceName`.

## Scoping with asset data

A naming convention breaks the day someone builds a domain controller called `ADS03`. Developer laptops rarely follow one at all. Use the SIEM's asset data instead, appended with `postprocessing`, because the join has to follow the finished detection logic. The Shai-Hulud npm worm ran [TruffleHog](https://github.com/trufflesecurity/trufflehog) from install scripts on developer machines ([Unit 42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)), where a build agent might do the same legitimately.

```sigma live targets="splunk,kusto@microsoft_xdr,esql@ecs_windows" focus="2-3"
title: Install script runs a secret scanner
scope:
  - developer_workstation
logsource:
  product: windows
  category: process_creation
detection:
  installer:
    ParentImage|endswith:
      - '\node.exe'
      - '\bun.exe'
  scanner:
    - Image|endswith: '\trufflehog.exe'
    - CommandLine|contains: 'trufflehog'
  condition: installer and scanner
level: high
```
```json events
[
  {"_expect": true, "_note": "A Node install script runs TruffleHog over the developer's home folder", "ParentImage": "C:\\Program Files\\nodejs\\node.exe", "Image": "C:\\Users\\dev\\AppData\\Local\\Temp\\trufflehog.exe", "CommandLine": "trufflehog.exe filesystem C:\\Users\\dev --json"},
  {"_expect": true, "_note": "A Bun install script starts cmd to run TruffleHog on the repo", "ParentImage": "C:\\Users\\dev\\.bun\\bin\\bun.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c trufflehog git file://. --only-verified"},
  {"_expect": false, "_note": "Node runs git fetch as part of a normal build", "ParentImage": "C:\\Program Files\\nodejs\\node.exe", "Image": "C:\\Program Files\\Git\\cmd\\git.exe", "CommandLine": "git fetch --tags"},
  {"_expect": false, "_note": "A developer runs TruffleHog by hand against the example GitHub org", "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Tools\\trufflehog.exe", "CommandLine": "trufflehog.exe github --org=example"}
]
```
```yaml pipeline target="splunk" focus="8-9"
name: Developer workstations
priority: 100
postprocessing:
  - id: scope_developer_workstations
    type: simple_template
    template: |-
      {query}
      | lookup assets.csv nt_host AS host OUTPUT category
      | where category="developer"
    rule_conditions:
      - type: rule_attribute
        attribute: scope
        op: in
        value: developer_workstation
```
```yaml pipeline target="kusto" focus="8-12"
name: Developer workstations
priority: 100
postprocessing:
  - id: scope_developer_workstations
    type: simple_template
    template: |-
      {query}
      | join kind=leftsemi (
          DeviceInfo
          | where Timestamp > ago(7d) and MachineGroup == "Developer workstations"
          | distinct DeviceId
        ) on DeviceId
    rule_conditions:
      - type: rule_attribute
        attribute: scope
        op: in
        value: developer_workstation
```
```yaml pipeline target="esql" focus="8-9"
name: Developer workstations
priority: 100
postprocessing:
  - id: scope_developer_workstations
    type: simple_template
    template: |-
      {query}
      | LOOKUP JOIN assets ON host.name
      | WHERE asset.category == "developer"
    rule_conditions:
      - type: rule_attribute
        attribute: scope
        op: in
        value: developer_workstation
```

| SIEM | Asset list | Pipeline adds |
| --- | --- | --- |
| Splunk | A lookup file, or the [ES asset framework](https://docs.splunk.com/Documentation/ES/latest/Admin/Addassetandidentitydata) | `lookup` on the host, then `where` |
| Defender XDR | [Device groups](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups) | A `leftsemi` join on `DeviceInfo` |
| Elastic | A [lookup index](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join) | `LOOKUP JOIN` on `host.name`, then `WHERE` |

Hosts missing from the asset list drop out, so keep it current. To exclude a group instead, flip the last line: `where isnull(category) OR category!="developer"` in Splunk keeps unknown hosts covered, and `kind=leftanti` does the same in KQL.

## Filter, pipeline or rule?

The rule describes the attack, the filter describes your environment, and the pipeline describes your SIEM. Anything you would delete before contributing the rule to SigmaHQ belongs in a filter or a pipeline.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (`filter_*` selection) | The exclusion holds in every environment | Windows Update's own `wuauclt.exe` running signed binaries |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, deployment tools |
| Pipeline (`add_condition`) | It applies to every rule for a target or scope | Production indexes, [domain controllers](#scoping-to-hosts) |

The SigmaHQ [rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md) draw the same line with `filter_main_*` and `filter_optional_*`.

> [!WARNING] Filters are visible to anyone who reads your repository
> A filter tells an attacker what to imitate. Prefer fields they cannot easily set, such as the parent path, a signer or a host group. The [encoded commands page](/docs/deeper/encoded) shows a URL filter walked past with a decoy.

## References

- [SigmaHQ: Processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [Sigma specification: scope](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#scope)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [pySigma: Transformations](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/transformations/__init__.py)
- [pySigma: Failure transformations](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/transformations/failure.py)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Splunk CIM: Endpoint data model](https://docs.splunk.com/Documentation/CIM/latest/User/Endpoint)
- [Elastic Common Schema: Process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)
- [Splunk ES: Asset and identity data](https://docs.splunk.com/Documentation/ES/latest/Admin/Addassetandidentitydata)
- [Defender XDR: DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
- [Elastic: ES|QL LOOKUP JOIN](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join)
- [Unit 42: Shai-Hulud npm supply chain attack](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
- [sysmon-modular](https://github.com/olafhartong/sysmon-modular)
