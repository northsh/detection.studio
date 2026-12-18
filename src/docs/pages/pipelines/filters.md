---
icon: filter
title: Filters
description: Keep exclusions for your own tools in filter files, check their rule IDs, and decide what goes in a rule, a filter or a pipeline.
badges: ["filters"]
---

> [!TIP] Do this
> 1. Keep exclusions in `filters/`, one file per noisy tool, keyed on fields the attacker does not control.
> 2. Convert with `sigma convert -t splunk -p pipelines/splunk_cim.yml --filter filters/ rules/`, and fail CI when a filter names a rule ID that does not exist.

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

## Filter, pipeline or rule?

The rule describes the attack, the filter describes your environment, and the pipeline describes your SIEM. Anything you would delete before contributing the rule to SigmaHQ belongs in a filter or a pipeline.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (`filter_*` selection) | The exclusion holds in every environment | Windows Update's own `wuauclt.exe` running signed binaries |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, a group of hosts such as domain controllers |
| Pipeline (`add_condition`) | It applies to every rule for a target or log source | Index names, [schedules and triage columns](/docs/pipelines#settings-per-rule) |

The SigmaHQ [rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md) draw the same line with `filter_main_*` and `filter_optional_*`.

> [!WARNING] Filters are visible to anyone who reads your repository
> A filter tells an attacker what to imitate. Prefer fields they cannot easily set, such as the parent path, a signer or a host group. The [encoded commands page](/docs/deeper/encoded) shows a URL filter walked past with a decoy.

## References

- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
