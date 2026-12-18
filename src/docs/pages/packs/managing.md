---
icon: database
title: Managing detections
description: Keep rules in git, promote them by status, and fork upstream rules cleanly.
badges: ["detection-as-code", "status", "related"]
---

Importing a rule pack takes an afternoon. Running it for two years is the real job. Over that time, upstream rules change and get deprecated, your own rules pile up next to them, exclusions accumulate, and the analyst who wrote half of them moves to another team. Without a structure, nobody can say which rules are in production, why a rule was changed, or whether a rule still fires at all.

Detection-as-code is the practice of treating rules like software: every rule lives in a git repository, every change goes through a pull request, and a CI [pipeline](/docs/pipelines) tests and converts the rules before anything reaches the SIEM. [Splunk](/docs/splunk)'s [security_content](https://github.com/splunk/security_content) and Elastic's [detection-rules](https://github.com/elastic/detection-rules) repositories both work this way, and SigmaHQ itself runs schema checks, [regression tests](https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md) and false positive tests on every pull request.

This page covers a repository layout for Sigma, a status lifecycle you can enforce, and the right way to fork an upstream rule. It ends with rolling changes out without flooding the queue.

## Repository layout

The layout below separates three things that change for different reasons. Upstream rules change when you upgrade the pinned release. Your own rules change when your team writes or tunes them. Filters and pipelines change when your environment changes. Keeping them in separate folders means a reviewer can tell at a glance which kind of change a pull request makes.

```text
detections/
├── rules/
│   ├── upstream/          # SigmaHQ release, never edited by hand
│   └── local/             # your own rules and forks of upstream rules
├── filters/               # environment exclusions, one file per tool or team
├── pipelines/             # field mappings, scoping and the production gate
├── tests/
│   └── events/            # true and false positive events, one file per rule id
├── scripts/               # check_filters.py, deprecation checks and similar
└── .github/
    └── CODEOWNERS         # who reviews which folder
```

The rule for `rules/upstream/` is absolute: nobody edits it. If an upstream rule needs an exclusion, it goes in `filters/`. If it needs different logic, it is forked into `rules/local/` with a new `id`, as shown later on this page. That one rule is what makes upgrades a matter of replacing a folder.

## Checks in CI

A useful CI pipeline for this repository runs four steps on every pull request, and fails the build if any of them fails.

```bash
sigma check --fail-on-issues rules/
python scripts/check_filters.py
sigma convert -t splunk -p splunk_windows -p pipelines/production-gate.yml \
  --filter filters/ -s rules/ -o build/production.conf
sigma match --filter filters/ --product windows --category process_creation \
  --fail-on-match -e tests/events/benign-windows.jsonl rules/
```

Note the `--fail-on-issues` flag. By default `sigma check` reports validation issues, such as a detection that the condition never uses, and still exits with success, so a CI job without the flag passes rules with obvious mistakes. The [filters page](/docs/pipelines/filters) has `check_filters.py`, which fails the build when a filter names a rule `id` that does not exist.

The last step is a false positive test. Recent versions of [sigma-cli](https://github.com/SigmaHQ/sigma-cli) include `sigma match`, which evaluates rules directly against JSON Lines, JSON, CSV or EVTX events without a SIEM. With `--fail-on-match` it exits with an error if any rule matches, so a file of known benign events from your own environment becomes a test that every new rule and every upgrade must pass.

SigmaHQ runs the same idea on its own pull requests, matching every rule against baseline event logs from clean Windows installations. Checking [true positives](/docs/testing) needs a little more, because you have to compare each match with the rule it was meant for, but the JSON output (`-F jsonl`) makes that a short script.

> [!FIELD] Splunk Threat Research Team, 2026
> Detections in Splunk's security_content carry a `tests` block that points at recorded attack logs in the [attack_data](https://github.com/splunk/attack_data) repository, often captured from Atomic Red Team runs. The [comsvcs LSASS dump detection](https://github.com/splunk/security_content/blob/develop/detections/endpoint/dump_lsass_via_comsvcs_dll.yml) is one example. Keeping a true positive recording next to every rule is what lets a large team change rules without fear.

## Status lifecycle

The `status` field is the most useful field in a Sigma rule for operations, because it tells every tool and every person how far to trust the rule. The [specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#status) defines `experimental` (could be noisy), `test` (mostly stable, may need slight adjustments for an environment) and `stable` (fit for production), plus `deprecated` for rules replaced by another rule and `unsupported` for rules that cannot be used as written.

SigmaHQ requires every new rule to start as `experimental`, and it has a [script](https://github.com/SigmaHQ/sigma/blob/master/tests/promote_rules_status.py) that promotes `experimental` rules to `test` once they have gone 300 days without a change.

Use the same values in your own repository, but give them meanings your team can check. A status that nobody enforces drifts into decoration.

> [!FIELD] FireEye, 2020
> When FireEye disclosed in December 2020 that its red team tools had been stolen, it [published hundreds of countermeasures](https://cloud.google.com/blog/topics/threat-intelligence/unauthorized-access-of-fireeye-red-team-tools) in the same post. The [repository](https://github.com/mandiant/red_team_tool_countermeasures) labels each rule Production, meaning it should work with minimal tuning, or Supplemental, meaning it needs environment-specific tuning and suits hunting. Even a rushed release benefits from saying how far to trust each rule.

The definitions below work well in practice:

| Status | Meaning in your repository | Where it runs |
| --- | --- | --- |
| `experimental` | Written and tested against stored events, not yet measured on live data | Shadow mode: matches are recorded, nobody is paged |
| `test` | At least two weeks in shadow mode, alert volume known, every match reviewed | Production, at its stated level |
| `stable` | Three months in production with no logic changes and no open tuning requests | Production |
| `deprecated` | Replaced by another rule, named in `related` | Nowhere |

Promotion is a pull request that changes one line, and the description of that pull request is where the evidence goes: how many matches the rule produced in shadow mode, how many were true positives, and what was tuned. That record is what an auditor, or a new team member, will want a year later.

You can enforce the boundary between shadow and production in the conversion step instead of relying on people. The production gate on the [rule packs page](/docs/packs#building-your-own-package) refuses rules below `test`. A second pipeline that refuses rules at `test` and above builds the shadow set from the same folder:

```yaml [pipelines/shadow-only.yml]
name: Shadow only
priority: 10
transformations:
  - id: only_experimental
    type: rule_failure
    message: Rule is already in production
    rule_conditions:
      - type: rule_attribute
        attribute: status
        op: gte
        value: test
```

```bash
sigma convert -t splunk -p splunk_windows -p pipelines/production-gate.yml --filter filters/ -s rules/ -o build/production.conf
sigma convert -t splunk -p splunk_windows -p pipelines/shadow-only.yml --filter filters/ -s rules/ -o build/shadow.conf
```

Deploy `shadow.conf` as searches that write to a summary index or a low-priority queue, and `production.conf` as alerts. A rule moves from one file to the other when its status changes, and nothing else has to be edited.

## Forking an upstream rule

Sometimes a filter is not enough. You might need the rule to match a variant that upstream does not cover, or to run at a different level, or to use a field that only your EDR records. In that case the rule must be forked, and forking has a convention that keeps the history clear.

The [specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#identification) says a rule should get a new `id` when its logic changes substantially or when a rule is derived from another and both may remain active. The fork records where it came from in `related`, with type `derived`. Keeping the upstream `id` on a changed rule is the common mistake: two different rules then share an identifier, filters written for one apply to the other, and your next upgrade overwrites the fork or collides with it.

| `related` type | Meaning |
| --- | --- |
| `derived` | This rule was derived from the referenced rule, which may stay active |
| `obsolete` | This rule replaces the referenced rule, which is no longer used |
| `merged` | This rule was merged from the referenced rules |
| `renamed` | This rule previously had the referenced `id` |
| `similar` | Related rule, for example the same logic on a different log source |

The example below forks SigmaHQ's rclone rule (`e37db05d-d1f9-49c8-b464-cee1a4b11638`). Ransomware operators frequently use rclone to copy data out to cloud storage, and they often rename the binary: NCC Group's incident responders found it renamed to `svchost.exe` in one case. The upstream rule catches a renamed copy through the `Description` field, but this team's EDR does not record PE metadata, so a renamed rclone without `--no-check-certificate` slips through. The fork adds a selection for rclone's command-line structure on any binary.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="3-5,32-41"
title: Rclone execution, including renamed binaries
id: 4c1e8a52-7d3b-4f60-9a2e-5b8c0d1f6e73
related:
  - id: e37db05d-d1f9-49c8-b464-cee1a4b11638 # PUA - Rclone Execution (SigmaHQ)
    type: derived
status: experimental
description: Detects rclone, including renamed copies, by its command-line structure
author: Contoso detection team
date: 2026-12-18
tags:
  - attack.exfiltration
  - attack.t1567.002
logsource:
  product: windows
  category: process_creation
detection:
  selection_specific_options:
    CommandLine|contains|all:
      - '--config '
      - '--no-check-certificate '
      - ' copy '
  selection_rclone_img:
    - Image|endswith: '\rclone.exe'
    - Description: 'Rsync for cloud storage'
  selection_rclone_cli:
    CommandLine|contains:
      - 'copy'
      - 'sync'
      - 'config'
      - 'remote'
      - 'mega'
  selection_renamed_verb:
    CommandLine|contains:
      - ' copy '
      - ' sync '
  selection_renamed_flags:
    CommandLine|contains:
      - '--transfers'
      - '--multi-thread-streams'
      - '--ignore-existing'
  condition: selection_specific_options or all of selection_rclone_*
level: high
```
```json events
[
  {"_expect": true, "_note": "rclone by name", "Image": "C:\\Users\\Public\\rclone.exe", "CommandLine": "rclone.exe copy C:\\Shares\\Finance mega:finance --transfers 8"},
  {"_expect": true, "_note": "renamed rclone", "Image": "C:\\ProgramData\\svcupd.exe", "CommandLine": "svcupd.exe copy \\\\FS01\\Finance remote:loot --config C:\\ProgramData\\rc.conf --transfers 16 --ignore-existing"},
  {"_expect": false, "_note": "robocopy", "Image": "C:\\Windows\\System32\\Robocopy.exe", "CommandLine": "robocopy C:\\Data D:\\Backup /MIR /MT:16"},
  {"_expect": false, "_note": "git config", "Image": "C:\\Program Files\\Git\\cmd\\git.exe", "CommandLine": "git.exe config --global core.autocrlf true"}
]
```

The fork has a new `id`, points at the upstream rule with `type: derived`, and starts as `experimental` because it has not yet run on live data. The `selection_rclone_cli` list is trimmed for space. The renamed rclone event still shows in red, even though the new selections clearly describe it.

Before reading on, find out why. Look at which selections the condition uses, and fix the rule so the [renamed binary](/docs/deeper/renamed) is caught while `robocopy` and `git` stay quiet.

## The fixed fork

The two new selections were added to `detection`, but the condition was never updated, so they are defined and never evaluated. This is an easy mistake to make while editing someone else's rule, and the converted query gives no hint of it because unused selections do not appear in it. `sigma check` does catch it: it reports a `DanglingDetectionIssue`, "Rule defines detection that is not referenced from condition", which is one more reason to run it with `--fail-on-issues`.

Adding `or all of selection_renamed_*` to the condition fixes it. Requiring both a copy verb and one of rclone's tuning flags keeps the new branch narrow, so a generic `copy` in a command line does not trigger it.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="41"
title: Rclone execution, including renamed binaries
id: 4c1e8a52-7d3b-4f60-9a2e-5b8c0d1f6e73
related:
  - id: e37db05d-d1f9-49c8-b464-cee1a4b11638 # PUA - Rclone Execution (SigmaHQ)
    type: derived
status: experimental
description: Detects rclone, including renamed copies, by its command-line structure
author: Contoso detection team
date: 2026-12-18
tags:
  - attack.exfiltration
  - attack.t1567.002
logsource:
  product: windows
  category: process_creation
detection:
  selection_specific_options:
    CommandLine|contains|all:
      - '--config '
      - '--no-check-certificate '
      - ' copy '
  selection_rclone_img:
    - Image|endswith: '\rclone.exe'
    - Description: 'Rsync for cloud storage'
  selection_rclone_cli:
    CommandLine|contains:
      - 'copy'
      - 'sync'
      - 'config'
      - 'remote'
      - 'mega'
  selection_renamed_verb:
    CommandLine|contains:
      - ' copy '
      - ' sync '
  selection_renamed_flags:
    CommandLine|contains:
      - '--transfers'
      - '--multi-thread-streams'
      - '--ignore-existing'
  condition: selection_specific_options or all of selection_rclone_* or all of selection_renamed_*
level: high
```
```json events
[
  {"_expect": true, "_note": "rclone by name", "Image": "C:\\Users\\Public\\rclone.exe", "CommandLine": "rclone.exe copy C:\\Shares\\Finance mega:finance --transfers 8"},
  {"_expect": true, "_note": "renamed rclone", "Image": "C:\\ProgramData\\svcupd.exe", "CommandLine": "svcupd.exe copy \\\\FS01\\Finance remote:loot --config C:\\ProgramData\\rc.conf --transfers 16 --ignore-existing"},
  {"_expect": false, "_note": "robocopy", "Image": "C:\\Windows\\System32\\Robocopy.exe", "CommandLine": "robocopy C:\\Data D:\\Backup /MIR /MT:16"},
  {"_expect": false, "_note": "git config", "Image": "C:\\Program Files\\Git\\cmd\\git.exe", "CommandLine": "git.exe config --global core.autocrlf true"}
]
```

Once the fork is deployed, decide what happens to the upstream rule. If the fork covers everything upstream does, disable the upstream rule in your conversion so the same event does not raise two alerts. If you also want to contribute the improvement back, open a pull request to SigmaHQ with the new selection, and once it is merged and released you can delete the fork and go back to the upstream rule.

> [!NOTE] Licence and attribution
> SigmaHQ rules are released under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). If you share a modified rule, you must keep the original authors, a link to the rule set or rule, and a reference to the licence. Keeping the upstream `author` line and the `related` link in a fork covers most of this.

## Upstream deprecations

SigmaHQ deprecates rules regularly, usually because a newer rule covers the same behaviour better. A deprecated rule gets `status: deprecated`, moves from `rules/` to `deprecated/`, and keeps its `id`. The `deprecated/deprecated.csv` file lists each one with its title, creation date, last modification date and level.

The replacement is not always easy to find. The `related` entries on deprecated rules are not used consistently: some point at their replacement with `type: derived`, some with `similar`, and many have no `related` entry at all. The more reliable direction is the reverse. A replacement rule usually lists the rule it replaces with `type: obsolete`, as in this excerpt from SigmaHQ's nltest rule:

```yaml [rules/upstream/windows/process_creation/proc_creation_win_nltest_recon.yml]
title: Potential Recon Activity Via Nltest.EXE
id: 5cc90652-4cbd-4241-aa3b-4b462fa5a248
related:
  - id: 410ad193-a728-4107-bc79-4419789fcbf8
    type: similar
  - id: 903076ff-f442-475a-b667-4f246bcc203b
    type: similar
  - id: 77815820-246c-47b8-9741-e0def3f57308
    type: obsolete
```

Before each upgrade, list the upstream rules that moved to `deprecated/`, then check three things for each one. First, search the new release for a rule whose `related` list contains its `id` with `type: obsolete`. Second, search your `filters/` folder for its `id`, because a filter for a deprecated rule silently stops doing anything, and the exclusion needs to move to the replacement rule. Third, search `rules/local/` for forks that name it as `derived`, because the fork may now duplicate the replacement.

The same applies when you deprecate your own rules. Set `status: deprecated`, update `modified`, add the replacement to `related`, and keep the file for a release or two so anyone searching for the old `id` finds an explanation instead of nothing.

## Modified dates

The `modified` field records the last change to a rule, and the specification lists when to update it: a changed title, detection, level or [log source](/docs/sources), or a change of status to `deprecated`. Treat it as part of every pull request that touches those fields. It is the field your deprecation and promotion checks rely on, and it is how SigmaHQ's promotion script decides that a rule has been stable for long enough.

## Staged rollout

A new rule, or a newly enabled upstream rule, should never go straight to the paging queue. Run it in shadow mode first and measure it. The questions to answer in that period are simple: how many matches per day, on how many hosts, from how many distinct parent processes or users, and how many of them would an analyst have acted on.

Set a budget before you look at the numbers, because it is too easy to accept whatever the rule produces once you have invested in it. A reasonable starting point is that a `high` rule should average less than one alert a day across the estate after tuning, and a `medium` rule should produce matches an analyst can review in a few minutes a day. A rule that misses its budget stays in shadow mode while you add filters, or it moves to a scheduled hunt instead of an alert.

Lowering a rule's `level` in your fork is also a legitimate outcome. Many upstream `medium` rules are better used as context for an investigation than as alerts in their own right, and the specification describes `low` as "notable event but rarely an incident". Record that decision in the rule rather than in a SIEM setting, so the next person can see it.

## Ownership and review

Every rule needs an owner who answers when it misfires, and every change needs a reviewer who did not write it. GitHub and GitLab both support a `CODEOWNERS` file that assigns reviewers by path, which maps neatly onto the layout above. The detection team owns `rules/local/`, and the platform team owns `pipelines/`.

> [!WARNING] Filters need a second reviewer
> Changes to `filters/` should need a second detection engineer. A careless exclusion is the cheapest way to blind a rule, and it raises no error: the rule goes quiet and looks well tuned.

For rules that page someone, a short written strategy helps the analyst at 3 a.m. more than a perfect query does. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) asks for a goal, categorisation, a strategy abstract, technical context, blind spots and assumptions, false positives, validation, priority and response. Most of those map onto Sigma fields you already have (`description`, `tags`, `falsepositives`, `level`), and the rest fit in a Markdown file next to the rule.

## Coverage mapping

Teams are often asked what they cover. Sigma rules carry ATT&CK technique tags such as `attack.t1567.002`, and `sigma analyze attack` turns a folder of rules into an ATT&CK Navigator layer. Its `--min-status` and `--min-level` options matter here, because a heat map that counts `experimental` rules in shadow mode overstates what alerts.

```bash
sigma analyze attack count --min-status test --min-level high coverage.json rules/
```

Read the result with care. A technique with five rules is not five times better covered than a technique with one, and a rule only covers a technique if its log source is collected. The map is best used to find techniques with no rules at all, and to show which coverage depends on a single log source.

## References

- [Sigma rules specification: identification, status and modified](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [SigmaHQ rule conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq-rule-convention.md)
- [SigmaHQ deprecated rules summary](https://github.com/SigmaHQ/sigma/blob/master/deprecated/deprecated.csv)
- [SigmaHQ promotion script](https://github.com/SigmaHQ/sigma/blob/master/tests/promote_rules_status.py)
- [SigmaHQ regression tests](https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [NCC Group: Detecting Rclone](https://www.nccgroup.com/research/detecting-rclone-an-effective-tool-for-exfiltration/)
- [SigmaHQ: PUA - Rclone Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_pua_rclone_execution.yml)
- [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License)
- [Palantir Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [Detection Engineering Maturity Matrix (Kyle Bailey)](https://github.com/k-bailey/detection-engineering-maturity-matrix)
- [Splunk security_content](https://github.com/splunk/security_content)
- [Splunk attack_data](https://github.com/splunk/attack_data)
- [FireEye: Unauthorized access of FireEye red team tools (2020)](https://cloud.google.com/blog/topics/threat-intelligence/unauthorized-access-of-fireeye-red-team-tools)
- [Mandiant: red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures)
- [Elastic detection-rules](https://github.com/elastic/detection-rules)
