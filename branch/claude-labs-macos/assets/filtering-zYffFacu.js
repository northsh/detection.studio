var e=`---
icon: filter
title: Filtering false positives
description: Keep exclusions out of the rule in filter files, key them on fields an attacker can't control, check their rule IDs, and expire and review each one.
---

An exception for your own software belongs in a filter file, and the rule stays as published. An exclusion edited into an upstream rule is lost at the next update, and one scattered across saved searches has no owner. Sigma [filter files](https://sigmahq.io/docs/meta/filters.html) sit next to the rules, name the ones they apply to by \`id\`, and are applied at conversion.

<Flow title="Rule and filter joined at conversion" :steps="[
  { label: 'rules/', kind: 'file', sub: 'SigmaHQ rules, updated upstream', group: 'Git repository', icon: 'rule' },
  { label: 'filters/', kind: 'file', sub: 'your exclusions, keyed by rule id', group: 'Git repository' },
  { label: 'sigma convert --filter filters/', kind: 'process', via: 'CI job', icon: 'rule' },
  { label: 'Saved search', kind: 'query', sub: 'query with the exclusion applied', accent: true },
]" />

> [!TIP] Page summary
> - Keep exclusions in \`filters/\`, one file per noisy tool, keyed on fields the attacker does not control.
> - Fail CI when a filter names a rule ID that does not exist, and convert with the filters:
>   \`\`\`bash
>   sigma convert -t splunk --filter filters/ rules/
>   \`\`\`
> - Give each filter a \`reason\`, \`owner\` and \`review\` date, and list the overdue ones every month.

## Filters for exclusions

Your inventory agent runs \`net group "domain admins"\` nightly as \`svc_inventory\`, tripping the SigmaHQ enumeration rule. Open the filter tab first. It matches the agent's path and its account, for the reasons in [Choosing the key](/docs/executable-identity#choosing-the-key).

\`\`\`sigma live open="filter"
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

An attacker who runs \`net\` from their own shell with the stolen service account still alerts, because the parent isn't the agent. The query now ends in \`NOT (...)\`, and that third event is the test every filter needs. It performs the attack with the excluded attributes. It belongs in the rule's [attack file](/docs/testing#running-the-tests) so a filter that widens later fails CI. Anyone who reads the repository sees what to imitate, and the [encoded commands page](/docs/deeper/encoded) shows an attacker walking a URL filter past with a decoy.

> [!FIELD] Mandiant, 2020
> An exclusion on a single host or account name is the first thing a careful actor copies. In the SolarWinds intrusion, the actor named its servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor).

### Assumptions a filter makes

Every filter encodes untested beliefs about your estate. This one assumes only administrators can write to \`C:\\Program Files\\Contoso\\Inventory\\\`, that \`svc_inventory\` logs on nowhere else, and that the agent itself does not start \`cmd.exe\`. Write each assumption into the filter's \`reason\`, and recheck them when the tool is upgraded or moved, as the filter stays in force after the facts behind it change.

### Host lists in one place

Keep a host list in a pipeline's \`vars\` with a \`value_placeholders\` step, as [Field mapping](/docs/data-quality/field-mapping#host-lists-and-many-field-mappings) shows, so filters can share it. Write the selection as \`Computer|expand: '%scanner_hosts%'\`, and sigma-cli's Splunk backend writes:

\`\`\`spl
NOT (Computer IN ("SCAN01.contoso.com", "SCAN02.contoso.com"))
\`\`\`

Converting without that pipeline stops with \`Attempt to convert unhandled placeholder 'scanner_hosts'\`. A missing host list therefore fails the build.

### Rule, filter or pipeline

Anything you would delete before contributing the rule to SigmaHQ belongs in a filter or a pipeline.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (\`filter_main_*\` selection) | The exclusion holds in every environment | \`svchost.exe\` started by \`C:\\Windows\\System32\\services.exe\` |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, a group of hosts such as domain controllers |
| Pipeline (\`add_condition\`) | It applies to every rule for a target or log source | Index names, [schedules and triage columns](/docs/data-quality/field-mapping#settings-per-rule) |

## Wrong IDs fail silently

The agent also runs \`nltest /domain_trusts\`, which trips a second rule, and the same filter file doesn't stop it. Before reading on, try to make both events pass.

\`\`\`sigma live exercise focus="2"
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

> [!SUCCESS]- Show the answer
> The query has no \`NOT\` clause because this rule's \`id\` isn't in the filter's \`rules\` list. Add \`8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d\` and both events pass.

Check every rule ID in CI. The converter raises no error for a misspelled or deleted one. Run the script below on each pull request, and it fails when a filter names a rule that isn't in the repository. Keep the rule title as a comment beside each ID.

<details id="checking-filter-ids">
<summary>Check filter IDs in CI</summary>

The script needs PyYAML and runs as a step of the [CI workflow](/docs/detection-as-code/testing#workflow).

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

## Tune without editing

Once you edit an upstream rule, every release has to be merged into your copy by hand, and most teams stop upgrading soon after, whereas a filter leaves the rule untouched. Below is SigmaHQ's PsExec rule, trimmed, where your patch tool runs PsExec nightly as \`svc_patch\` from two servers, but the filter predates \`PATCH02\`.

\`\`\`sigma live exercise targets="splunk,esql,esql@ecs_windows" focus="16-20"
title: Psexec Execution
id: 730fc21b-eaff-474b-ad23-90fd265d4988
status: test
description: Detects user accept agreement execution in psexec commandline
author: omkar72
date: 2020-10-30
modified: 2023-02-28
tags:
  - attack.execution
  - attack.lateral-movement
  - attack.t1569
  - attack.t1021
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    - Image|endswith: '\\psexec.exe'
    - OriginalFileName: 'psexec.c'
  condition: selection
falsepositives:
  - Administrative scripts.
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker on jsmith's workstation runs PsExec from Temp against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Users\\\\jsmith\\\\AppData\\\\Local\\\\Temp\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "The attacker runs a renamed PsExec copy from ProgramData against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\ProgramData\\\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH01 pushes an install script with PsExec", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0142 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH02 pushes an install script with PsExec", "Computer": "PATCH02", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0187 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": true, "_note": "An attacker with the stolen patch account opens a shell on DC01", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\DC01 -s cmd.exe"}
]
\`\`\`
\`\`\`yaml filter focus="6-12"
title: Patch orchestration runs PsExec
logsource:
  category: process_creation
  product: windows
filter:
  rules:
    - 730fc21b-eaff-474b-ad23-90fd265d4988 # Psexec Execution (SigmaHQ)
  selection:
    Computer: 'PATCH01'
    User: 'CONTOSO\\svc_patch'
    ParentImage: 'C:\\Program Files\\Contoso\\Patch\\orchestrator.exe'
  condition: not selection
\`\`\`

The \`PATCH02\` job is a **False positive**. Before reading on, try to fix the filter so it's excluded and every other event behaves as expected. Watch the last event, where \`svc_patch\` launches PsExec from \`cmd.exe\`, as an attacker with the stolen password would.

## The tuned filter

> [!SUCCESS]- Show the answer
> Turn \`Computer\` into a list. A list means "any of these", while separate fields must all match. The filter reads "either patching server, and the patch account, and the orchestrator as parent".

\`\`\`sigma live targets="splunk,esql,esql@ecs_windows" focus="16-20"
title: Psexec Execution
id: 730fc21b-eaff-474b-ad23-90fd265d4988
status: test
description: Detects user accept agreement execution in psexec commandline
author: omkar72
date: 2020-10-30
modified: 2023-02-28
tags:
  - attack.execution
  - attack.lateral-movement
  - attack.t1569
  - attack.t1021
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    - Image|endswith: '\\psexec.exe'
    - OriginalFileName: 'psexec.c'
  condition: selection
falsepositives:
  - Administrative scripts.
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker on jsmith's workstation runs PsExec from Temp against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Users\\\\jsmith\\\\AppData\\\\Local\\\\Temp\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "The attacker runs a renamed PsExec copy from ProgramData against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\ProgramData\\\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH01 pushes an install script with PsExec", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0142 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH02 pushes an install script with PsExec", "Computer": "PATCH02", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0187 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": true, "_note": "An attacker with the stolen patch account opens a shell on DC01", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\DC01 -s cmd.exe"}
]
\`\`\`
\`\`\`yaml filter focus="8-14"
title: Patch orchestration runs PsExec
logsource:
  category: process_creation
  product: windows
filter:
  rules:
    - 730fc21b-eaff-474b-ad23-90fd265d4988 # Psexec Execution (SigmaHQ)
  selection:
    Computer:
      - 'PATCH01'
      - 'PATCH02'
    User: 'CONTOSO\\svc_patch'
    ParentImage: 'C:\\Program Files\\Contoso\\Patch\\orchestrator.exe'
  condition: not selection
\`\`\`

The upstream rule is untouched, so the next release replaces it without a merge.

After a week in production, sort your rules by alert count and write a filter for each of the top five.

<Cards>
<Card href="/docs/detection-as-code/rule-packs">Pin and upgrade the upstream pack these filters apply to.</Card>
</Cards>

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

Run the expiry check daily as well as on pull requests. It then fails on the day the filter expires. Sigma has no date type, so a filter can't expire by itself.

## Removing an expired filter

A failing expiry check changes nothing in the SIEM, where the saved search deployed in January still carries the \`NOT (...)\` clause for \`REDTEAM-JUMP01\` and keeps suppressing that host until a new build replaces it. Closing out an expired filter takes four steps.

1. Delete \`filters/pentest-2027-01.yml\` in a pull request. The [CI workflow](/docs/detection-as-code/testing#workflow) converts with \`--filter filters/\`, so the build artifact loses the clause.
2. Read the diff of the converted output in review. \`grep -c 'REDTEAM-JUMP01' build/savedsearches.conf\` should print \`0\`.
3. Merge and deploy the build, as [Deployment validation](/docs/detection-as-code/deployment#shadow-release-and-rollback) shows for each target.
4. Confirm the deployed search in the SIEM matches the build, then check that the rule alerts again. A [canary atomic](/docs/detection-as-code/deployment#atomics-on-canary-hosts) for the rule's technique proves it end to end.

A filter renewed instead of deleted needs a new \`expires\` date and a \`reason\` that names the extension.

## Reason, owner and review date

A filter added at 02:00 stays in force after the tool it allowed is retired, and an attacker who matches it raises no alert. Record a \`reason\`, \`owner\` and \`review\` date in the file. pySigma ignores unknown top-level keys, so sigma-cli 4.2.0 converts with them in place and \`sigma check\` raises nothing.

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

Every month, list overdue and undated filters and open a ticket per file. Unlike \`expires\`, a filter past \`review\` stays in force until its owner acts. ISO dates sort as text, so \`awk\` compares them. Cite a ticket in the reason too.

\`\`\`bash
grep -H '^review:' filters/*.yml | awk -v today="$(date +%F)" '$2 < today'
grep -L '^review:' filters/*.yml
\`\`\`

At review, the owner reads the filter beside the rule's recent alerts, then renews it with a new date, narrows it to fields an attacker can't control, or deletes it. Require a second reviewer on \`filters/\` with \`CODEOWNERS\`, as [Detection as code](/docs/detection-as-code#ownership-and-review) shows. Export exclusions kept in a managed platform's console each quarter and track the same three fields in tickets.

## References

- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [SigmaHQ: Psexec Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_psexec_execution.yml)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
`;export{e as default};
//# sourceMappingURL=filtering-zYffFacu.js.map