---
icon: filter
title: Filter files
description: Keep exclusions for your own tools in filter files, check their rule IDs, and silence a rule until a set date.
---

Your fleet runs software that looks like an attack to somebody's rule, and the exceptions for it belong to your environment rather than to the rule. This page keeps those exceptions in filter files, checks that each one names a real rule, and gives temporary ones an expiry date.

> [!TIP] Do this
> 1. Keep exclusions in `filters/`, one file per noisy tool, keyed on fields the attacker does not control.
> 2. Convert with `sigma convert -t splunk --filter filters/ rules/`, and fail CI when a filter names a rule ID that does not exist.

<Cards><Card title="Sigma filters" icon="book" href="https://sigmahq.io/docs/meta/filters.html">The SigmaHQ guide to filter files and how converters apply them.</Card></Cards>

## Filters for exclusions

Say your inventory agent runs `net group "domain admins"` every night as the `svc_inventory` account, so the domain admin enumeration rule fires every night too. You could add an exception to the rule, but the rule comes from SigmaHQ and every upstream update would overwrite it. You're better off putting the exception in a filter file, which [Getting started](/docs/first-rule#exclude-false-positives) introduced.

Open the filter tab first. It matches both the agent's path and its account, for the reasons in [Choosing the key](/docs/principles/behaviour#choosing-the-key).

```sigma live targets="splunk,esql,kusto@microsoft_xdr"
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
  {"_expect": true, "_note": "Attacker as jsmith", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\jsmith", "CommandLine": "net group \"domain admins\" /domain"},
  {"_expect": false, "_note": "Inventory agent", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "net group \"Domain Admins\" /domain"},
  {"_expect": true, "_note": "Stolen service account", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "net group \"domain admins\" /domain"}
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

The converted query now ends in a `NOT (...)` clause. The third event is an attacker who stole the service account password and runs `net` from their own shell, and it still alerts, because the parent process isn't the agent.

> [!FIELD] Mandiant, 2020
> In the SolarWinds intrusion, the actor named its servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor). An exclusion on one field an attacker controls, such as a host or account name, is the first thing that kind of actor copies.

### Host lists in one place

Your scanner hosts change more often than the filters that name them. Write the filter's selection as `Computer|expand: '%scanner_hosts%'` and keep the list in a pipeline's `vars` with a `value_placeholders` step, as [Pipelines](/docs/pipelines#host-lists-and-many-field-mappings) shows. Every filter that names the placeholder picks up a new scanner from one YAML change, and sigma-cli's Splunk backend turns the filter into `NOT (Computer IN ("SCAN01.contoso.com", "SCAN02.contoso.com"))`. If you convert without that pipeline, the run stops with `Attempt to convert unhandled placeholder 'scanner_hosts'`, so a missing host list fails your build instead of dropping the exclusion.

## Wrong IDs fail silently

The same agent also runs `nltest /domain_trusts`, which trips a second rule. The filter below is the same file as above, yet the agent's event still alerts. Before reading on, try to make both events pass.

```sigma live exercise targets="splunk,esql,kusto@microsoft_xdr" focus="2"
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
  {"_expect": true, "_note": "Attacker as jsmith", "Image": "C:\\Windows\\System32\\nltest.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\jsmith", "CommandLine": "nltest /domain_trusts /all_trusts"},
  {"_expect": false, "_note": "Inventory agent", "Image": "C:\\Windows\\System32\\nltest.exe", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "nltest /domain_trusts"}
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

The query has no `NOT` clause, because this rule's `id` isn't in the filter's `rules` list. Add `8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d` in the filter tab and both events pass. The converter raises no error for a misspelled or deleted ID either, so keep the rule title as a comment next to each one and check the IDs in CI.

<details id="checking-filter-ids">
<summary>Check filter IDs in CI</summary>

This script collects every rule `id` and fails if a filter lists one that doesn't exist. It needs Python and PyYAML.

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

</details>

<details>
<summary>Filter, pipeline or rule?</summary>

The rule describes the attack, the filter describes your environment, and the pipeline describes your SIEM. Anything you would delete before contributing the rule to SigmaHQ belongs in a filter or a pipeline.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (`filter_main_*` selection) | The exclusion holds in every environment | `svchost.exe` started by `C:\Windows\System32\services.exe` |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, a group of hosts such as domain controllers |
| Pipeline (`add_condition`) | It applies to every rule for a target or log source | Index names, [schedules and triage columns](/docs/pipelines#settings-per-rule) |

The SigmaHQ [rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md) draw the same line with `filter_main_*` and `filter_optional_*`.

</details>

## Silence a rule until a date

Some exceptions should only last a while. A pentest runs for two weeks and trips the same rule all day, and you want the alerts back the morning it ends without anyone having to remember to remove the filter. You can give the filter an `expires` date, which pySigma ignores, and fail CI once that date has passed.

```yaml [filters/pentest-2027-01.yml]
title: January pentest from the red team jump host
expires: 2027-02-01
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    Computer: 'REDTEAM-JUMP01.contoso.com'
  condition: not selection
```
```python [scripts/check_expiry.py]
import datetime, pathlib, sys, yaml

today = datetime.date.today()
expired = []
for path in pathlib.Path("filters").rglob("*.yml"):
    for doc in yaml.safe_load_all(path.read_text()):
        expires = (doc or {}).get("expires")
        if expires and datetime.date.fromisoformat(str(expires)) <= today:
            expired.append(f"{path}: expired {expires}")

if expired:
    print("Remove or renew these filters:", *expired, sep="\n  ")
    sys.exit(1)
```

Run it on a daily schedule as well as on pull requests, so the failure shows up on the day the filter expires.

You might wonder why the filter doesn't expire itself. Sigma has no date type, so a filter can't compare an event's timestamp to a date. In Splunk you can get close with epoch seconds on `_time`, since `_time|lt: 1801440000` converts to `NOT _time<1801440000` and the silence lifts by itself on 1 February 2027. ES|QL and KQL store time as a datetime, though, so the same number doesn't work there, and the CI check works on every backend.

> [!WARNING] Filters are visible to anyone who reads your repository
> A filter tells an attacker exactly what to imitate, so key it on values they can't produce, as [Choosing the key](/docs/principles/behaviour#choosing-the-key) describes. The [encoded commands page](/docs/deeper/encoded) shows an attacker walking a URL filter past with a decoy.

## References

- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [SigmaHQ on Medium: Connecting Sigma rule sets to your environment with processing pipelines](https://medium.com/sigma-hq/connecting-sigma-rule-sets-to-your-environment-with-processing-pipelines-4ee1bd577070)
- [Panther: Your guide to the Sigma rules open standard](https://panther.com/blog/your-guide-to-the-sigma-rules-open-standard-for-threat-detection)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
