---
icon: target
title: Scope a rule to some hosts
description: The rule says which machines it is for, and a pipeline knows how to find them in each SIEM.
badges: ["scope", "add_condition"]
---

Some rules only make sense on a few machines. A new scheduled task on a domain controller deserves a look, while the same event on a laptop is routine. Sigma has a field for this: [`scope`](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#scope) lists the kinds of machine a rule is meant for.

The rule should not say how to find those machines, because every SIEM stores hosts differently. That knowledge belongs in a [pipeline](https://sigmahq.io/docs/digging-deeper/pipelines.html), which is written once and applied to every rule that asks for it.

## What if we only want domain controllers?

Start with the rule. It asks for domain controllers and says nothing about host names.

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
  {"_expect": true, "_note": "DC01", "ComputerName": "DC01.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /create /tn Updater /tr C:\\ProgramData\\u.exe /sc onstart /ru SYSTEM"},
  {"_expect": false, "_note": "WS-114", "ComputerName": "WS-114.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /create /tn Updater /tr C:\\ProgramData\\u.exe /sc onstart /ru SYSTEM"},
  {"_expect": false, "_note": "DC02", "ComputerName": "DC02.corp.example", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /query /fo LIST"}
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

Two pipelines do the work, and the pipeline tabs above show both.

- **`domain_controllers.yml`** adds `ComputerName: 'DC*'` to any rule whose `scope` contains `domain_controller`. The [`rule_attribute`](https://sigmahq.io/docs/digging-deeper/pipelines.html) condition reads the rule's own fields, so rules without that scope pass through unchanged.
- **`host_field.yml`** maps `ComputerName` to the host field of the selected SIEM. Switch the target to see Splunk's `host`, Elastic's `host.name` and Defender's `DeviceName`.

The priorities matter. The scope runs first at 10, the host mapping runs at 11, and the built-in pipelines run after both. Each step sees the rule as the step before it left it.

> [!TIP] Name patterns are the weakest signal
> A naming convention breaks the day someone builds `ADS03`. If your SIEM knows which hosts are domain controllers, use that instead. The next example shows how to read an asset list.

## What if we only want developer workstations?

Developer laptops rarely follow a naming convention, so a name pattern will not find them. The answer has to come from asset data, and every SIEM keeps that somewhere different. The rule still only says what it wants.

In September 2025 the Shai-Hulud worm spread through npm packages. Its install script downloaded [TruffleHog](https://github.com/trufflesecurity/trufflehog) to harvest tokens from the developer's machine ([Unit 42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/), [CISA](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)). A package manager that starts a secret scanner is worth an alert on a laptop. On a build agent it may be part of the pipeline, so the rule is scoped to developer workstations.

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
  {"_expect": true, "ParentImage": "C:\\Program Files\\nodejs\\node.exe", "Image": "C:\\Users\\dev\\AppData\\Local\\Temp\\trufflehog.exe", "CommandLine": "trufflehog.exe filesystem C:\\Users\\dev --json"},
  {"_expect": true, "ParentImage": "C:\\Users\\dev\\.bun\\bin\\bun.exe", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c trufflehog git file://. --only-verified"},
  {"_expect": false, "ParentImage": "C:\\Program Files\\nodejs\\node.exe", "Image": "C:\\Program Files\\Git\\cmd\\git.exe", "CommandLine": "git fetch --tags"},
  {"_expect": false, "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Tools\\trufflehog.exe", "CommandLine": "trufflehog.exe github --org=example"}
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

Each SIEM gets its own pipeline, and each one appends a join to its asset data.

| SIEM | Where the asset list lives | What the pipeline adds |
| --- | --- | --- |
| Splunk | A lookup file, or the [Enterprise Security asset framework](https://docs.splunk.com/Documentation/ES/latest/Admin/Addassetandidentitydata) | `lookup` on the host, then `where` on its category |
| Defender XDR | [Device groups](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups), which can be built from device tags | A `leftsemi` join on `DeviceInfo`, which keeps only matching devices |
| Elastic | A [lookup index](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join) | `LOOKUP JOIN` on `host.name`, then `WHERE` on the category |

The last test event is TruffleHog started from Explorer, which is a person scanning their own repositories. The rule ignores it because the parent is not a package manager.

> [!NOTE]
> Rows without a match in the asset list are dropped. A laptop that is missing from the list is therefore invisible to this rule, so keep the list current or alert on hosts that have no category.

## Everywhere except some hosts

To run a rule on every host except a group, flip the last line of the pipeline: `where isnull(category) OR category!="developer"` in Splunk, or `kind=leftanti` in KQL.

When the exception belongs to one environment rather than to the rule, use a [Sigma filter](https://sigmahq.io/docs/meta/filters.html). A filter is a separate file that names the rules it applies to, so the shared rule stays untouched.

```yaml [not-on-dev-workstations.yml]
title: Not on developer workstations
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 5f3c1c2a-1111-4222-8333-944455556666 # Encoded PowerShell
  selection:
    ComputerName|startswith: 'DEV-'
  condition: not selection
```

`sigma convert --filter not-on-dev-workstations.yml` appends `NOT ComputerName="DEV-*"` to the encoded PowerShell rule and to no other rule.

## References

- [Sigma specification: scope](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#scope)
- [SigmaHQ: Processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Splunk ES: Asset and identity data](https://docs.splunk.com/Documentation/ES/latest/Admin/Addassetandidentitydata)
- [Defender XDR: DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
- [Elastic: ES|QL LOOKUP JOIN](https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join)
- [Unit 42: Shai-Hulud npm supply chain attack](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
