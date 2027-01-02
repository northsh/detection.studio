---
icon: filter
title: Filtering false positives
description: Keep exclusions out of the rule in filter files, key them on fields an attacker can't control, check their rule IDs, and expire and review each one.
---

When a routine job keeps triggering a detection rule, the difficulty is working out how to recognise that job without overlooking someone else doing much the same thing. We'll use a nightly inventory check to see how a Sigma filter makes that distinction, then look at how to test the filter and when to take it out.

Suppose your inventory software checks who belongs to the Domain Admins group every night. Someone exploring your network might run the same command to find out which accounts have the most privileges, so it makes sense that the rule picks up both.

What sets the inventory check apart is how it runs. You know which program starts the command and which account it uses. You can put those details in one of Sigma's [filter files](https://sigmahq.io/docs/meta/filters.html) alongside the rules and list the `id` of each rule the exception applies to.

Follow the two files through the diagram. When you convert the rule into a query for your SIEM, Sigma uses the filter to add the exception. Keeping the files separate means you can take the next update from SigmaHQ without having to work your changes back in by hand.

If several saved searches need the same exception, the filter also gives you one place to record who looks after it.

<Flow title="Rule and filter joined at conversion" :steps="[
  { label: 'rules/', kind: 'file', sub: 'SigmaHQ rules, updated upstream', group: 'Git repository', icon: 'rule' },
  { label: 'filters/', kind: 'file', sub: 'your exclusions, keyed by rule id', group: 'Git repository' },
  { label: 'sigma convert --filter filters/', kind: 'process', via: 'CI job', icon: 'rule' },
  { label: 'Saved search', kind: 'query', sub: 'query with the exclusion applied', accent: true },
]" />

> [!TIP] Page summary
> - Keep exclusions in `filters/`, one file per noisy tool, keyed on fields the attacker does not control.
> - Fail CI when a filter names a rule ID that does not exist, and convert with the filters:
>   ```bash
>   sigma convert -t splunk --filter filters/ rules/
>   ```
> - Give each filter a `reason`, `owner` and `review` date, and list the overdue ones every month.

## Filters for exclusions

In the first example, the inventory agent runs `net group "domain admins"` each night as `svc_inventory`. Open the filter tab to see how the two details we know about the job work together. The filter only excludes the command when the inventory agent starts it under the expected account. [Choosing the key](/docs/executable-identity#choosing-the-key) explains how much you can rely on the agent's path.

```sigma live open="filter"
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

The third test event shows why we bother checking which program started the command. Someone has used the stolen inventory account to run `net` from a command prompt. If we'd excluded the account alone, we'd have missed that event. The query's `NOT (...)` clause also checks the parent process, so the event still matches.

Keep that event in the rule's [attack file](/docs/testing#running-the-tests) so CI will tell you if a later change makes the filter too broad.

Consider who can read the filter. Anyone with access to the repository can see which details the exception depends on and may be able to reproduce some of them in a command of their own. The [encoded commands page](/docs/deeper/encoded) shows how a decoy URL can fool a filter.

> [!FIELD] Mandiant, 2020
> An exclusion on a single host or account name is the first thing a careful actor copies. In the SolarWinds intrusion, the actor named its servers after [legitimate hostnames in each victim's environment](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor).

### Assumptions a filter makes

The path to the inventory agent is useful evidence only if you know who can put a program there. Check whether anyone besides administrators can write to `C:\Program Files\Contoso\Inventory\`, where else `svc_inventory` logs on and whether the agent ever starts `cmd.exe` itself. Record these assumptions in the filter's `reason` so whoever moves or upgrades the agent knows what to check again.

### Host lists in one place

If several filters use the same list of scanner hosts, adding a machine means finding every copy. Keep one list in the pipeline's `vars` and use the `value_placeholders` step described in [Field mapping](/docs/data-quality/field-mapping#host-lists-and-many-field-mappings). With that pipeline, sigma-cli's Splunk backend expands `Computer|expand: '%scanner_hosts%'` into the two names below.

```spl
NOT (Computer IN ("SCAN01.contoso.com", "SCAN02.contoso.com"))
```

Try leaving the pipeline out. The converter can't look up the host names and stops with `Attempt to convert unhandled placeholder 'scanner_hosts'`, which gives you a chance to put the list back before you deploy the search.

### Rule, filter or pipeline

Who else needs the exception? If you'd keep it when contributing the rule to SigmaHQ, it may belong in the rule itself. If the exception is specific to your environment, the choice between a filter and a pipeline depends on whether it applies to a few named rules or to every rule that reads a particular log.

| Where | Use it when | Example |
| --- | --- | --- |
| In the rule (`filter_main_*` selection) | The exclusion holds in every environment | `svchost.exe` started by `C:\Windows\System32\services.exe` |
| Filter file | It is specific to your environment and to named rules | Your inventory agent, scanner hosts, a group of hosts such as domain controllers |
| Pipeline (`add_condition`) | It applies to every rule for a target or log source | Index names, [schedules and triage columns](/docs/data-quality/field-mapping#settings-per-rule) |

## Wrong IDs fail silently

During the same nightly run, the inventory agent checks which other domains yours trusts. The agent uses the same account and starts the command itself, yet `nltest /domain_trusts` still triggers a second rule. Before reading on, try to work out why the filter has no effect here and get both tests to pass.

```sigma live exercise focus="2"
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

> [!SUCCESS]- Show the answer
> The query has no `NOT` clause because this rule's `id` isn't in the filter's `rules` list. Add `8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d` and both events pass.

You might expect conversion to fail if you mistype a rule ID or delete a rule that a filter still refers to. As the exercise shows, you can get a working query without the exception you were counting on.

Run the script below on each pull request to fail CI when a filter names a rule that's missing from the repository. Including the title in a comment beside each ID also makes the list easier to review.

<details id="checking-filter-ids">
<summary>Check filter IDs in CI</summary>

The script needs PyYAML and runs as a step of the [CI workflow](/docs/detection-as-code/testing#workflow).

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

</details>

## Tune without editing

If a routine job starts generating alerts again, check what changed about the job before you touch the rule. In this shortened version of SigmaHQ's PsExec example, the patching team runs PsExec every night as `svc_patch`. They've added a second server, `PATCH02`, but the filter still lists only the first one.

```sigma live exercise targets="splunk,esql,esql@ecs_windows" focus="16-20"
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
    - Image|endswith: '\psexec.exe'
    - OriginalFileName: 'psexec.c'
  condition: selection
falsepositives:
  - Administrative scripts.
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker on jsmith's workstation runs PsExec from Temp against FS01", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "The attacker runs a renamed PsExec copy from ProgramData against FS01", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH01 pushes an install script with PsExec", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0142 -s C:\\Patch\\install.cmd"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH02 pushes an install script with PsExec", "Computer": "PATCH02", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0187 -s C:\\Patch\\install.cmd"},
  {"_expect": true, "_note": "An attacker with the stolen patch account opens a shell on DC01", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\DC01 -s cmd.exe"}
]
```
```yaml filter focus="6-12"
title: Patch orchestration runs PsExec
logsource:
  category: process_creation
  product: windows
filter:
  rules:
    - 730fc21b-eaff-474b-ad23-90fd265d4988 # Psexec Execution (SigmaHQ)
  selection:
    Computer: 'PATCH01'
    User: 'CONTOSO\svc_patch'
    ParentImage: 'C:\Program Files\Contoso\Patch\orchestrator.exe'
  condition: not selection
```

The `PATCH02` job is a **False positive**. Before reading on, try to fix the filter so it's excluded and every other event behaves as expected. Watch the last event, where `svc_patch` launches PsExec from `cmd.exe`, as an attacker with the stolen password would.

## The tuned filter

> [!SUCCESS]- Show the answer
> Either server can run the patching job, so put both names in a list under `Computer`. Only one name has to match. Whichever server runs the job, the orchestrator must still start PsExec under the patch account.

```sigma live targets="splunk,esql,esql@ecs_windows" focus="16-20"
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
    - Image|endswith: '\psexec.exe'
    - OriginalFileName: 'psexec.c'
  condition: selection
falsepositives:
  - Administrative scripts.
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker on jsmith's workstation runs PsExec from Temp against FS01", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "The attacker runs a renamed PsExec copy from ProgramData against FS01", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH01 pushes an install script with PsExec", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0142 -s C:\\Patch\\install.cmd"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH02 pushes an install script with PsExec", "Computer": "PATCH02", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0187 -s C:\\Patch\\install.cmd"},
  {"_expect": true, "_note": "An attacker with the stolen patch account opens a shell on DC01", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\DC01 -s cmd.exe"}
]
```
```yaml filter focus="8-14"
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
    User: 'CONTOSO\svc_patch'
    ParentImage: 'C:\Program Files\Contoso\Patch\orchestrator.exe'
  condition: not selection
```

Only the filter changed. When SigmaHQ publishes an update, you can replace the rule without having to work out which of your local changes you need to carry over to the new version.

After a week in production, sort your rules by alert count and review the five busiest ones. For each recurring false positive, look for a detail that distinguishes the routine job from the activity you want to catch before writing a filter.

<Cards>
<Card href="/docs/detection-as-code/rule-packs">Pin and upgrade the upstream pack these filters apply to.</Card>
</Cards>

## Silence a rule until a date

Some exceptions have a natural end date. If you've agreed to suppress alerts from a particular host during a two-week penetration test, you'll want to see those alerts again on the morning the test ends. Give the filter an `expires` date. Since pySigma ignores that field, the build needs to check it for you.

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

Sigma has no date type, so the filter can't expire by itself. Run the check daily as well as on pull requests. That way the build fails on the expiry date even if the rules haven't changed that week.

## Removing an expired filter

Even after the expiry check fails, the saved search you deployed in January still excludes the test host. To restore alerts, replace the search that contains the `NOT (...)` clause for `REDTEAM-JUMP01` and check the result in your SIEM.

1. Delete `filters/pentest-2027-01.yml` in a pull request. The [CI workflow](/docs/detection-as-code/testing#workflow) converts with `--filter filters/`, so the build artifact loses the clause.
2. Read the diff of the converted output in review. `grep -c 'REDTEAM-JUMP01' build/savedsearches.conf` should print `0`.
3. Merge and deploy the build, as [Deployment validation](/docs/detection-as-code/deployment#shadow-release-and-rollback) shows for each target.
4. Confirm the deployed search matches the build. Run a [canary atomic](/docs/detection-as-code/deployment#atomics-on-canary-hosts) for the rule's technique and check that the alert reaches the analyst's queue again.

If the test runs over, update `expires` and explain the extension in `reason`.

## Reason, owner and review date

An inventory agent might be in service for years, which makes it easy to forget about its filter when you finally retire it. An exception you added at 02:00 will still suppress matching activity long after the last inventory run.

Include a link to the original ticket in the `reason` so the next person can see why the exception was agreed. Give the filter an `owner` and a `review` date so someone knows when to check whether you still need it.

pySigma ignores unfamiliar top-level keys. With these fields in place, sigma-cli 4.2.0 converts the rule and `sigma check` reports no errors.

```yaml [filters/inventory-agent.yml]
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
    ParentImage: 'C:\Program Files\Contoso\Inventory\inventory-agent.exe'
    User: 'CONTOSO\svc_inventory'
  condition: not selection
```

An exception with an `expires` date has an agreed end. A `review` date serves a different purpose. It gives the owner a chance to decide whether the exception still makes sense while the saved search continues to apply it.

Each month, open a ticket for each filter with an overdue or missing date. The command below uses `awk` to compare ISO dates as text, which works because the year comes first, followed by the month and day.

```bash
grep -H '^review:' filters/*.yml | awk -v today="$(date +%F)" '$2 < today'
grep -L '^review:' filters/*.yml
```

The owner can then compare the filter with recent alerts and decide whether to renew it with a new date, narrow it to fields an attacker can't control or remove it. Require a second reviewer on `filters/` with `CODEOWNERS`, as [Detection as code](/docs/detection-as-code#ownership-and-review) shows.

If some exceptions live in a managed platform's console, export them each quarter and track the same three fields in tickets so those exceptions get a review too.

## References

- [SigmaHQ: Filters](https://sigmahq.io/docs/meta/filters.html)
- [Sigma specification: Filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [SigmaHQ: Rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [SigmaHQ: Psexec Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_psexec_execution.yml)
- [Mandiant: SUNBURST backdoor (2020)](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor)
