var e=`---
icon: filter
title: Filter files
description: Keep exclusions in filter files, check their rule IDs, silence a rule until a date, and review each exclusion on schedule.
---

Exceptions for your own software belong to your environment, so keep them out of the rule and in filter files.

> [!TIP] Do this
> 1. Keep exclusions in \`filters/\`, one file per noisy tool, keyed on fields the attacker does not control.
> 2. Convert with \`sigma convert -t splunk --filter filters/ rules/\`, and fail CI when a filter names a rule ID that does not exist.
> 3. Give each filter a \`reason\`, \`owner\` and \`review\` date, and list the overdue ones every month.

<Cards><Card title="Sigma filters" icon="book" href="https://sigmahq.io/docs/meta/filters.html">The SigmaHQ guide to filter files and how converters apply them.</Card></Cards>

## Filters for exclusions

Your inventory agent runs \`net group "domain admins"\` nightly as \`svc_inventory\`, tripping the SigmaHQ enumeration rule. An exception edited into the rule is lost at the next upstream update, so it goes in a filter file. Open the filter tab first. It matches the agent's path and its account, for the reasons in [Choosing the key](/docs/principles/behaviour#choosing-the-key).

\`\`\`sigma live targets="splunk,esql,kusto@microsoft_xdr"
title: Domain admin group enumeration
id: 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\net.exe'
      - '\\net1.exe'
  selection_cli:
    CommandLine|contains|all:
      - ' group '
      - 'domain admins'
  condition: all of selection_*
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Attacker as jsmith", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\jsmith", "CommandLine": "net group \\"domain admins\\" /domain"},
  {"_expect": false, "_note": "Inventory agent", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "User": "CONTOSO\\\\svc_inventory", "CommandLine": "net group \\"Domain Admins\\" /domain"},
  {"_expect": true, "_note": "Stolen service account", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\svc_inventory", "CommandLine": "net group \\"domain admins\\" /domain"}
]
\`\`\`
\`\`\`yaml filter focus="6-11"
title: Asset inventory runs discovery commands
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
    User: 'CONTOSO\\svc_inventory'
  condition: not selection
\`\`\`

The query now ends in \`NOT (...)\`. The third event, an attacker running \`net\` from their own shell with the stolen service account, still alerts because the parent isn't the agent. Anyone who reads the repository sees what to imitate, and the [encoded commands page](/docs/deeper/encoded) shows an attacker walking a URL filter past with a decoy.

> [!FIELD] Mandiant, 2020
> In the SolarWinds intrusion, the actor named its servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor). An exclusion on a single host or account name is the first thing that kind of actor copies.

### Host lists in one place

Write the selection as \`Computer|expand: '%scanner_hosts%'\` and keep the list in a pipeline's \`vars\` with a \`value_placeholders\` step, as [Pipelines](/docs/pipelines#host-lists-and-many-field-mappings) shows. sigma-cli's Splunk backend then writes \`NOT (Computer IN ("SCAN01.contoso.com", "SCAN02.contoso.com"))\`. Converting without that pipeline stops with \`Attempt to convert unhandled placeholder 'scanner_hosts'\`, so a missing host list fails the build instead of dropping the exclusion.

## Wrong IDs fail silently

The agent also runs \`nltest /domain_trusts\`, which trips a second rule, and the same filter file doesn't stop it. Before reading on, try to make both events pass.

\`\`\`sigma live exercise targets="splunk,esql,kusto@microsoft_xdr" focus="2"
title: Domain trust discovery with nltest
id: 8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\nltest.exe'
    CommandLine|contains|windash:
      - '/domain_trusts'
      - '/dclist:'
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Attacker as jsmith", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\jsmith", "CommandLine": "nltest /domain_trusts /all_trusts"},
  {"_expect": false, "_note": "Inventory agent", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "User": "CONTOSO\\\\svc_inventory", "CommandLine": "nltest /domain_trusts"}
]
\`\`\`
\`\`\`yaml filter focus="6-7"
title: Asset inventory runs discovery commands
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
    User: 'CONTOSO\\svc_inventory'
  condition: not selection
\`\`\`

The query has no \`NOT\` clause because this rule's \`id\` isn't in the filter's \`rules\` list. Add \`8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d\` and both events pass. The converter raises no error for a misspelled or deleted ID, so keep the rule title as a comment beside each one and check the IDs in CI.

<details id="checking-filter-ids">
<summary>Check filter IDs in CI</summary>

This script fails if a filter lists a rule \`id\` that doesn't exist. It needs PyYAML and runs as a step of the [CI workflow](/docs/ci).

\`\`\`python [scripts/check_filters.py]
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
    print("Filters reference rules that do not exist:", *missing, sep="\\n  ")
    sys.exit(1)
\`\`\`

</details>

<details>
<summary>Filter, pipeline or rule?</summary>

Anything you would delete before contributing the rule to SigmaHQ belongs in a filter or a pipeline.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (\`filter_main_*\` selection) | The exclusion holds in every environment | \`svchost.exe\` started by \`C:\\Windows\\System32\\services.exe\` |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, a group of hosts such as domain controllers |
| Pipeline (\`add_condition\`) | It applies to every rule for a target or log source | Index names, [schedules and triage columns](/docs/pipelines#settings-per-rule) |

</details>

## Silence a rule until a date

A two-week pentest trips the same rule all day, and the alerts should come back the morning it ends. Give the filter an \`expires\` date, which pySigma ignores, and fail CI once it has passed.

\`\`\`yaml [filters/pentest-2027-01.yml]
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
\`\`\`
\`\`\`python [scripts/check_expiry.py]
import datetime, pathlib, sys, yaml

today = datetime.date.today()
expired = []
for path in pathlib.Path("filters").rglob("*.yml"):
    for doc in yaml.safe_load_all(path.read_text()):
        expires = (doc or {}).get("expires")
        if expires and datetime.date.fromisoformat(str(expires)) <= today:
            expired.append(f"{path}: expired {expires}")

if expired:
    print("Remove or renew these filters:", *expired, sep="\\n  ")
    sys.exit(1)
\`\`\`

Run it daily as well as on pull requests, so it fails on the day the filter expires. Sigma has no date type, so a filter can't expire by itself.

## Reason, owner and review date

A filter added at 2 a.m. outlives the tool it allowed, and an attacker who matches it raises no alert. pySigma ignores unknown top-level keys, so sigma-cli 4.2.0 converts with these in place and \`sigma check\` raises nothing.

\`\`\`yaml [filters/inventory-agent.yml]
title: Asset inventory runs discovery commands
reason: Nightly AD inventory by inventory-agent.exe, approved in CHG-5120
owner: alice@contoso.com
review: 2027-03-31
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
    User: 'CONTOSO\\svc_inventory'
  condition: not selection
\`\`\`

Cite a ticket in the reason. Unlike \`expires\`, a filter past \`review\` stays in force until its owner acts. Every month, list overdue and undated filters and open a ticket per file. ISO dates sort as text, so \`awk\` compares them.

\`\`\`bash
grep -H '^review:' filters/*.yml | awk -v today="$(date +%F)" '$2 < today'
grep -L '^review:' filters/*.yml
\`\`\`

The owner reads the filter beside the rule's recent alerts, then renews it with a new date, narrows it to fields an attacker can't control, or deletes it. Require a second reviewer on \`filters/\` with \`CODEOWNERS\`, as [Managing rule packs](/docs/packs/managing#ownership-and-review) shows. Export exclusions kept in a managed platform's console each quarter and track the same three fields in tickets.

## References

- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
`;export{e as default};
//# sourceMappingURL=filters-BY-W1cWU.js.map