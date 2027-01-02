var e=`---
icon: filter
title: Filtering false positives
description: Keep exclusions out of the rule in filter files, key them on fields an attacker can't control, check their rule IDs, and expire and review each one.
---

When the same inventory check triggers an alert night after night, how do you recognise the job without overlooking someone who runs the same command by hand?

Suppose your inventory software checks who belongs to the Domain Admins group every night. Someone exploring your network might run the same command to find out which accounts have the most privileges, so it makes sense that the rule picks up both.

What sets the inventory check apart is how it runs. You know which program starts the command and which account it uses. You can put those details in one of Sigma's [filter files](https://sigmahq.io/docs/meta/filters.html) alongside the rules and list the \`id\` of each rule it applies to. When you convert the rules into queries for your SIEM, Sigma adds the exception to each of those queries. That leaves you free to take the next update from SigmaHQ without having to work your changes back in by hand.

Keeping the exception beside the rule also gives you one place to track who owns it, even if several saved searches use it.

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

Each night the agent runs \`net group "domain admins"\` as \`svc_inventory\`, which triggers SigmaHQ's enumeration rule. Open the filter tab and look at how the agent's path and account work together. [Choosing the key](/docs/executable-identity#choosing-the-key) explains how much you can rely on the path.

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

Compare the last two events. In both, the inventory account runs \`net\`, but in the third event someone has stolen the account and run the command from a shell. The query's \`NOT (...)\` clause only excludes the inventory job when the agent starts the command. The third event still matches.

Keep that third event in the rule's [attack file](/docs/testing#running-the-tests). If a later edit widens the filter to exclude the account regardless of the parent, the test will fail in CI. Anyone who can read the repository can see which details to imitate. The [encoded commands page](/docs/deeper/encoded) shows how a decoy URL can fool a filter.

> [!FIELD] Mandiant, 2020
> An exclusion on a single host or account name is the first thing a careful actor copies. In the SolarWinds intrusion, the actor named its servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor).

### Assumptions a filter makes

The path to the inventory agent is useful evidence only if you know who can put a program there. Check whether anyone besides administrators can write to \`C:\\Program Files\\Contoso\\Inventory\\\`, where else \`svc_inventory\` logs on and whether the agent ever starts \`cmd.exe\` itself. Record these assumptions in the filter's \`reason\` so whoever moves or upgrades the agent knows what to check again.

### Host lists in one place

If several filters use the same list of scanner hosts, adding a machine means finding every copy. Keep one list in the pipeline's \`vars\` and use the \`value_placeholders\` step described in [Field mapping](/docs/data-quality/field-mapping#host-lists-and-many-field-mappings). With that pipeline, sigma-cli's Splunk backend expands \`Computer|expand: '%scanner_hosts%'\` into the two names below.

\`\`\`spl
NOT (Computer IN ("SCAN01.contoso.com", "SCAN02.contoso.com"))
\`\`\`

Converting without that pipeline stops with \`Attempt to convert unhandled placeholder 'scanner_hosts'\`. A missing host list therefore fails the build.

### Rule, filter or pipeline

Imagine contributing your rule to SigmaHQ. If you'd remove the inventory exception before sending it, keep it in a filter or pipeline. The choice depends on which rules need the exception.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (\`filter_main_*\` selection) | The exclusion holds in every environment | \`svchost.exe\` started by \`C:\\Windows\\System32\\services.exe\` |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, a group of hosts such as domain controllers |
| Pipeline (\`add_condition\`) | It applies to every rule for a target or log source | Index names, [schedules and triage columns](/docs/data-quality/field-mapping#settings-per-rule) |

## Wrong IDs fail silently

The inventory agent also checks which domains yours trusts. Its command, \`nltest /domain_trusts\`, triggers a second rule even with the filter in place. Before reading on, try to get both tests to pass.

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

Check the IDs. Conversion can still succeed if someone mistypes a rule ID in a filter or deletes the rule from the repository without removing its ID from the filter. Run the script below on each pull request to fail CI when a filter names a rule missing from the repository. A comment beside each ID with the rule title makes the list easier to review.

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

If a routine job starts generating alerts again, check what changed about the job before you touch the rule. In this shortened version of SigmaHQ's PsExec example, the patching team runs PsExec every night as \`svc_patch\`. They've added a second server, \`PATCH02\`, but the filter still lists only the first one.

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

Keeping the server names in the filter leaves the upstream rule untouched. You can take the next SigmaHQ release without merging your changes by hand.

After a week in production, sort your rules by alert count and write a filter for each of the top five.

<Cards>
<Card href="/docs/detection-as-code/rule-packs">Pin and upgrade the upstream pack these filters apply to.</Card>
</Cards>

## Silence a rule until a date

During a two-week penetration test, the same host triggers a rule all day. To get alerts back the morning the test ends, give the filter an \`expires\` date and have CI check it. pySigma ignores that field.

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

Even after the expiry check fails, the saved search you deployed in January still excludes the test host. To restore alerts, replace the search that contains the \`NOT (...)\` clause for \`REDTEAM-JUMP01\` and check the result in your SIEM.

1. Delete \`filters/pentest-2027-01.yml\` in a pull request. The [CI workflow](/docs/detection-as-code/testing#workflow) converts with \`--filter filters/\`, so the build artifact loses the clause.
2. Read the diff of the converted output in review. \`grep -c 'REDTEAM-JUMP01' build/savedsearches.conf\` should print \`0\`.
3. Merge and deploy the build, as [Deployment validation](/docs/detection-as-code/deployment#shadow-release-and-rollback) shows for each target.
4. Confirm the deployed search in the SIEM matches the build, then check that the rule alerts again. A [canary atomic](/docs/detection-as-code/deployment#atomics-on-canary-hosts) for the rule's technique proves it end to end.

If the test runs over, update \`expires\` and explain the extension in \`reason\`.

## Reason, owner and review date

An exception you added at 02:00 can still suppress alerts years after you've retired the inventory agent. The rule still ignores activity that matches the exception. Give the next reviewer a way to follow up by recording a \`reason\`, an \`owner\` and a \`review\` date.

pySigma ignores unfamiliar top-level keys. With these fields in place, sigma-cli 4.2.0 converts the rule and \`sigma check\` reports no errors.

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

Each month, open a ticket for each filter with an overdue or missing review date. The build check fails on the \`expires\` date. The \`review\` date tells the owner when to reconsider the filter. In either case the exclusion stays active until you replace the saved search. The command below uses \`awk\` to compare ISO dates as text because the year comes first, followed by the month and day. Include the original ticket in the filter's reason.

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
//# sourceMappingURL=filtering-BRRkrw0D.js.map