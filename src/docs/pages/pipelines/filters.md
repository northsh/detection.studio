---
icon: filter
title: Filters
description: Keep exclusions in one file and apply them to every rule they name.
badges: ["filters", "rules", "CI"]
---

Every environment has tools that behave like attackers. Asset inventory agents enumerate domain admins, vulnerability scanners probe every port, and deployment tools run encoded PowerShell on thousands of hosts. Each of these trips several detection rules at once, and each needs an exclusion that only makes sense in your environment.

The obvious place for that exclusion is inside each rule, and that is where it causes the most trouble. The same exclusion ends up copied into five rules, one copy gets updated and the others do not, and rules pulled from SigmaHQ can no longer be updated without merging your edits back in.

[Sigma filters](https://sigmahq.io/docs/meta/filters.html) solve this by moving the exclusion into a separate file that names the rules it applies to. This page shows how a filter attaches to rules, how it fails when it names the wrong rule, and where an exclusion belongs.

## How filters attach

A filter file looks like a small rule. It has a `title`, a `logsource`, and a `filter` block that holds a `rules` list, one or more selections and a condition. At conversion time, the converter looks at each rule it is about to convert, and if the rule's `id` appears in the filter's `rules` list and the [log sources](/docs/sources) are compatible, it adds the filter's condition to the rule with `and`.

The rule below detects enumeration of the Domain Admins group with `net.exe` ([T1069.002](https://attack.mitre.org/techniques/T1069/002/)). In this environment an asset inventory agent runs the same command every night as a dedicated service account. The filter excludes it, but only when both the parent process and the account match, because either one alone is something an attacker could reproduce.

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
  {"_expect": true, "_note": "attacker", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\jsmith", "CommandLine": "net group \"domain admins\" /domain"},
  {"_expect": false, "_note": "inventory agent", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "net group \"Domain Admins\" /domain"},
  {"_expect": true, "_note": "stolen service account", "Image": "C:\\Windows\\System32\\net.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "net group \"domain admins\" /domain"}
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

The converted query ends in a `NOT (...)` clause built from the filter, exactly as if the selection had been written into the rule. The third event shows why the filter checks two fields. An attacker who has stolen the service account's password can run `net group` as `svc_inventory`, but they run it from their own shell, so the parent does not match and the alert still fires.

> [!FIELD] Mandiant, 2020
> In the SolarWinds intrusion, the actor named its command and control servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) and used IP addresses in the victim's own country. An exclusion on a single field an attacker controls, such as a host or account name, is the first thing that kind of actor copies.

## Wrong IDs fail silently

The inventory agent also runs `nltest` to list domain trusts ([T1482](https://attack.mitre.org/techniques/T1482/)), which trips a second rule. The rule below has its own `id`, and the filter on this block is the same file as above. Look at the events before you read on.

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
  {"_expect": true, "_note": "attacker", "Image": "C:\\Windows\\System32\\nltest.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CONTOSO\\jsmith", "CommandLine": "nltest /domain_trusts /all_trusts"},
  {"_expect": false, "_note": "inventory agent", "Image": "C:\\Windows\\System32\\nltest.exe", "ParentImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "User": "CONTOSO\\svc_inventory", "CommandLine": "nltest /domain_trusts"}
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

The inventory agent's event shows in red, and the converted query has no `NOT` clause at all. The filter loaded without an error, but this rule's `id` is not in its `rules` list, so the converter skipped it. Open the filter tab and add `8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d` to the list. The query gains the exclusion and both events pass.

This is the failure mode to plan for. A filter that points at a misspelled or deleted rule ID is silently ignored, and the first sign is the alert queue filling up again. Keep the rule's title as a comment next to each ID, as above, so a reviewer can see what each line is meant to reach.

> [!FIELD] The DFIR Report, 2020
> In [Ryuk in 5 Hours](https://thedfirreport.com/2020/10/18/ryuk-in-5-hours/), the operators ran `nltest /domain_trusts /all_trusts`, `nltest /dclist:` and `net group "Domain admins" /DOMAIN` early in the intrusion, the same commands as the two rules on this page. Discovery rules like these fire on real attacks as well as on inventory agents, so an exclusion that is too wide costs you one of the earliest signals in a ransomware case.

## Checking IDs in CI

Because a broken reference produces no error, it is worth a check of its own. The script below collects every rule `id` in the repository and fails if any filter lists an ID that does not exist. It needs only Python and PyYAML.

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

Run it next to `sigma check`, and convert with the filters folder so production queries always include the exclusions:

```bash
python scripts/check_filters.py
sigma convert -t splunk -p splunk_windows --filter filters/ rules/
```

## Filter, pipeline or rule?

Sigma gives you three places to put an exclusion. The rule describes the attack, the filter describes your environment, and the pipeline describes your SIEM. Putting an exclusion in the wrong layer is how rules become impossible to share or to update.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (`filter_*` selection) | The exclusion is true in every environment | Windows Update's own `wuauclt.exe` running signed binaries |
| Filter file | The exclusion is specific to your environment and applies to named rules | Your inventory agent, scanner hosts, deployment tools |
| Pipeline (`add_condition`) | The condition applies to every rule for a target, regardless of ID | Restricting rules to production indexes, or to [domain controllers](/docs/pipelines/scope) |

A useful test is to imagine contributing the rule to SigmaHQ. Anything you would have to delete before opening the pull request belongs in a filter or a pipeline, not in the rule. The SigmaHQ [rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md) draw the same line with `filter_main_*` for exclusions every environment needs and `filter_optional_*` for software only some run.

> [!WARNING] Filters are visible to anyone who reads your repository
> A filter tells an attacker exactly what to imitate to stay hidden. Prefer fields the attacker cannot easily set, such as the parent process path, a signer or a host group, and avoid filtering on command-line text alone. The [encoded commands page](/docs/deeper/encoded) shows a filter on a URL being walked past with a decoy.

## References

- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [ATT&CK T1069.002: Domain Groups](https://attack.mitre.org/techniques/T1069/002/)
- [ATT&CK T1482: Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [The DFIR Report: Ryuk in 5 Hours (2020)](https://thedfirreport.com/2020/10/18/ryuk-in-5-hours/)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
