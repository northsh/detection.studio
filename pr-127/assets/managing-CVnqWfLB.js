var e=`---
icon: database
title: Managing detections
description: Keep rules in git, promote them by status, and fork upstream rules cleanly.
badges: ["detection-as-code", "status", "related"]
---

> [!TIP] Do this
> 1. Keep upstream rules, your own rules, filters and pipelines in separate folders, and don't edit \`rules/upstream/\` by hand.
> 2. Gate every pull request on \`sigma check --fail-on-issues\` and the tests in [Testing in CI](/docs/ci).
> 3. Build a shadow set from \`experimental\` rules and a production set from \`test\` and up, and promote with a one-line pull request.
> 4. Fork an upstream rule with a new \`id\` and \`related: type: derived\`.
> 5. Before each upgrade, look up every newly deprecated rule's \`id\` in \`filters/\` and \`rules/local/\`.

[Splunk](/docs/splunk)'s [security_content](https://github.com/splunk/security_content), Elastic's [detection-rules](https://github.com/elastic/detection-rules) and SigmaHQ all keep rules in git and test every pull request before anything reaches the SIEM. This page sets up the same for Sigma.

## Repository layout

Upstream rules change when you upgrade the pinned release, your own rules when your team writes or tunes them, and filters and pipelines when your environment changes. Separate folders show a reviewer which kind of change a pull request makes.

\`\`\`text
detections/
├── rules/
│   ├── upstream/          # SigmaHQ release, never edited by hand
│   └── local/             # your own rules and forks of upstream rules
├── filters/               # environment exclusions, one file per tool or team
├── pipelines/             # field mappings, scoping and the production gate
├── tests/
│   ├── attacks/           # <rule file name>.jsonl, every line must match
│   └── benign/            # one file per log source, no rule may match
├── scripts/               # check_filters.py, deprecation checks and similar
└── .github/
    └── CODEOWNERS         # who reviews which folder
\`\`\`

An exclusion for an upstream rule goes in \`filters/\`, and different logic goes in a [fork](#forking-an-upstream-rule) in \`rules/local/\`. Upgrades then come down to replacing one folder.

## Checks in CI

Every pull request should lint, prove each rule still fires on its recorded attack, prove nothing fires on benign events, and build the deployable output. [Testing in CI](/docs/ci) has the workflow, tested in GitHub Actions, for this same layout.

> [!FIELD] Splunk Threat Research Team, 2026
> Detections in Splunk's security_content carry a \`tests\` block that points at recorded attack logs in the [attack_data](https://github.com/splunk/attack_data) repository, often captured from Atomic Red Team runs. The [comsvcs LSASS dump detection](https://github.com/splunk/security_content/blob/develop/detections/endpoint/dump_lsass_via_comsvcs_dll.yml) is one example. Keeping a true positive recording next to every rule is what lets a large team change rules without fear.

## Status lifecycle

The \`status\` field is the most useful field in a Sigma rule for operations, because it tells every tool and every person how far to trust the rule. The [specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#status) defines \`experimental\` (could be noisy), \`test\` (mostly stable, may need slight adjustments for an environment) and \`stable\` (fit for production), plus \`deprecated\` for rules replaced by another rule and \`unsupported\` for rules that can't be used as written.

SigmaHQ requires every new rule to start as \`experimental\`, and its [script](https://github.com/SigmaHQ/sigma/blob/master/tests/promote_rules_status.py) promotes \`experimental\` rules to \`test\` once they have gone 300 days without a change. Use the same values in your own repository, with meanings your team can check.

> [!FIELD] FireEye, 2020
> When FireEye disclosed in December 2020 that its red team tools had been stolen, it [published hundreds of countermeasures](https://cloud.google.com/blog/topics/threat-intelligence/unauthorized-access-of-fireeye-red-team-tools) in the same post. The [repository](https://github.com/mandiant/red_team_tool_countermeasures) labels each rule Production, meaning it should work with minimal tuning, or Supplemental, meaning it needs environment-specific tuning and suits hunting. Even a rushed release benefits from saying how far to trust each rule.

| Status | Meaning in your repository | Where it runs |
| --- | --- | --- |
| \`experimental\` | Written and tested against stored events, not yet measured on live data | Shadow mode: matches are recorded without paging anyone |
| \`test\` | At least two weeks in shadow mode, alert volume known, every match reviewed | Production, at its stated level |
| \`stable\` | Three months in production with no logic changes and no open tuning requests | Production |
| \`deprecated\` | Replaced by another rule, named in \`related\` | Nowhere |

Promotion is a pull request that changes one line, and the description of that pull request is where the evidence goes: how many matches the rule produced in shadow mode, how many were true positives, and what was tuned. That record is what an auditor, or a new team member, will want a year later.

You can enforce the boundary between shadow and production in the conversion step instead of relying on people. The production gate on the [rule packs page](/docs/packs#build-your-own-gate) refuses rules below \`test\`. A second pipeline that refuses rules at \`test\` and above builds the shadow set from the same folder:

\`\`\`yaml [pipelines/shadow-only.yml]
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
\`\`\`

\`\`\`bash
sigma convert -t splunk -p splunk_windows --filter filters/ rules/ -o /dev/null
sigma convert -t splunk -p splunk_windows -p pipelines/production-gate.yml --filter filters/ -s rules/ -o build/production.conf
sigma convert -t splunk -p splunk_windows -p pipelines/shadow-only.yml --filter filters/ -s rules/ -o build/shadow.conf
\`\`\`

The first command converts every rule without \`-s\`, so a rule that fails for any reason other than its status still fails the build. Deploy \`shadow.conf\` as searches that write to a summary index or a low-priority queue, and \`production.conf\` as alerts. A rule moves from one file to the other when its status changes, and nothing else has to be edited.

## Forking an upstream rule

Sometimes a filter isn't enough. You might need the rule to match a variant that upstream doesn't cover, or to run at a different level, or to use a field that only your EDR (endpoint detection and response) records. In that case you have to fork the rule, and forking has a convention that keeps the history clear.

The [specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#identification) says a rule should get a new \`id\` when its logic changes substantially or when a rule is derived from another and both may remain active. The fork records where it came from in \`related\`, with type \`derived\`. Keeping the upstream \`id\` on a changed rule is the common mistake: two different rules then share an identifier, filters written for one apply to the other, and your next upgrade overwrites the fork or collides with it.

\`sigma check\` catches a kept \`id\`, but only when it sees both files in one run. Run \`sigma check --fail-on-issues rules/\` with \`upstream/\` and \`local/\` inside, and it reports an \`IdentifierCollisionIssue\` for the shared \`id\` and a \`DuplicateTitleIssue\` for a kept title, which \`--fail-on-issues\` turns into a red build. Check \`rules/local/\` alone and the fork passes, so you should keep both folders in the same command.

| \`related\` type | Meaning |
| --- | --- |
| \`derived\` | This rule was derived from the referenced rule, which may stay active |
| \`obsolete\` | This rule replaces the referenced rule, which is now retired |
| \`merged\` | This rule was merged from the referenced rules |
| \`renamed\` | This rule previously had the referenced \`id\` |
| \`similar\` | Related rule, for example the same logic on a different log source |

The example below forks SigmaHQ's rclone rule (\`e37db05d-d1f9-49c8-b464-cee1a4b11638\`). Ransomware operators frequently use rclone to copy data out to cloud storage, and they often rename the binary: NCC Group's incident responders found it renamed to \`svchost.exe\` in one case. The upstream rule catches a renamed copy through the \`Description\` field, but this team's EDR doesn't record PE metadata, so a renamed rclone without \`--no-check-certificate\` slips through. The fork adds a selection for rclone's command-line structure on any binary.

\`\`\`sigma live exercise targets="splunk,esql,kusto@microsoft_xdr" focus="3-5,32-41"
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
    - Image|endswith: '\\rclone.exe'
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
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker runs rclone to copy the Finance share to MEGA", "Image": "C:\\\\Users\\\\Public\\\\rclone.exe", "CommandLine": "rclone.exe copy C:\\\\Shares\\\\Finance mega:finance --transfers 8"},
  {"_expect": true, "_note": "An attacker runs rclone renamed as svcupd.exe to copy Finance files out", "Image": "C:\\\\ProgramData\\\\svcupd.exe", "CommandLine": "svcupd.exe copy \\\\\\\\FS01\\\\Finance remote:loot --config C:\\\\ProgramData\\\\rc.conf --transfers 16 --ignore-existing"},
  {"_expect": false, "_note": "A user mirrors a data folder to a backup drive with robocopy", "Image": "C:\\\\Windows\\\\System32\\\\Robocopy.exe", "CommandLine": "robocopy C:\\\\Data D:\\\\Backup /MIR /MT:16"},
  {"_expect": false, "_note": "A developer sets a global line-ending option in git", "Image": "C:\\\\Program Files\\\\Git\\\\cmd\\\\git.exe", "CommandLine": "git.exe config --global core.autocrlf true"}
]
\`\`\`

The fork has a new \`id\`, points at the upstream rule with \`type: derived\`, and starts as \`experimental\` because it hasn't yet run on live data. The \`selection_rclone_cli\` list is trimmed for space. The renamed rclone event is still **Missed**, even though the new selections clearly describe it.

Before reading on, find out why. Look at which selections the condition uses, and fix the rule so the [renamed binary](/docs/deeper/renamed) is caught while \`robocopy\` and \`git\` stay quiet.

## The fixed fork

The two new selections were added to \`detection\`, but the condition was not updated, so they are defined and left unevaluated. This is an easy mistake to make while editing someone else's rule, and the converted query gives no hint of it because unused selections don't appear in it. \`sigma check\` does catch it: it reports a \`DanglingDetectionIssue\`, "Rule defines detection that isn't referenced from condition", which is one more reason to run it with \`--fail-on-issues\`.

Adding \`or all of selection_renamed_*\` to the condition fixes it. Requiring both a copy verb and one of rclone's tuning flags keeps the new branch narrow, so a generic \`copy\` in a command line doesn't trigger it.

\`\`\`sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="41"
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
    - Image|endswith: '\\rclone.exe'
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
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker runs rclone to copy the Finance share to MEGA", "Image": "C:\\\\Users\\\\Public\\\\rclone.exe", "CommandLine": "rclone.exe copy C:\\\\Shares\\\\Finance mega:finance --transfers 8"},
  {"_expect": true, "_note": "An attacker runs rclone renamed as svcupd.exe to copy Finance files out", "Image": "C:\\\\ProgramData\\\\svcupd.exe", "CommandLine": "svcupd.exe copy \\\\\\\\FS01\\\\Finance remote:loot --config C:\\\\ProgramData\\\\rc.conf --transfers 16 --ignore-existing"},
  {"_expect": false, "_note": "A user mirrors a data folder to a backup drive with robocopy", "Image": "C:\\\\Windows\\\\System32\\\\Robocopy.exe", "CommandLine": "robocopy C:\\\\Data D:\\\\Backup /MIR /MT:16"},
  {"_expect": false, "_note": "A developer sets a global line-ending option in git", "Image": "C:\\\\Program Files\\\\Git\\\\cmd\\\\git.exe", "CommandLine": "git.exe config --global core.autocrlf true"}
]
\`\`\`

Once the fork is deployed, decide what happens to the upstream rule. If the fork matches what the upstream rule matches, disable the upstream rule in your conversion so the same event doesn't raise two alerts. If you also want to contribute the improvement back, open a pull request to SigmaHQ with the new selection, and once it is merged and released you can delete the fork and go back to the upstream rule.

You'll want to keep the upstream \`author\` line and the \`related\` link in every fork, which covers most of what SigmaHQ's [licence](/docs/packs#licences) asks of a shared rule.

## Upstream deprecations

SigmaHQ deprecates rules regularly, usually because a newer rule covers the same behaviour better. A deprecated rule gets \`status: deprecated\`, moves from \`rules/\` to \`deprecated/\`, and keeps its \`id\`. The \`deprecated/deprecated.csv\` file lists each one with its title, creation date, last modification date and level.

The replacement can be hard to find. The \`related\` entries on deprecated rules aren't used consistently: some point at their replacement with \`type: derived\`, some with \`similar\`, and many have no \`related\` entry at all. The more reliable direction is the reverse. A replacement rule usually lists the rule it replaces with \`type: obsolete\`, as in this excerpt from SigmaHQ's nltest rule:

\`\`\`yaml [rules/upstream/windows/process_creation/proc_creation_win_nltest_recon.yml]
title: Potential Recon Activity Via Nltest.EXE
id: 5cc90652-4cbd-4241-aa3b-4b462fa5a248
related:
  - id: 410ad193-a728-4107-bc79-4419789fcbf8
    type: similar
  - id: 903076ff-f442-475a-b667-4f246bcc203b
    type: similar
  - id: 77815820-246c-47b8-9741-e0def3f57308
    type: obsolete
\`\`\`

Before each upgrade, look up the \`id\` of every rule that moved to \`deprecated/\`. With SigmaHQ pinned as a submodule in \`vendor/sigma\`, as on the [rule packs page](/docs/packs#pin-and-upgrade), one loop does it:

\`\`\`bash
git -C vendor/sigma diff --name-only --diff-filter=AR r2026-04-01 r2026-07-01 -- deprecated/ |
while read -r f; do
  id=$(awk '/^id:/ {print $2; exit}' "vendor/sigma/$f")
  echo "== $f $id"
  grep -rl "$id" vendor/sigma/rules vendor/sigma/rules-emerging-threats filters/ rules/local/
done
\`\`\`

A hit under \`vendor/sigma\` is usually the replacement, listing the old \`id\` with \`type: obsolete\`. A hit in \`filters/\` is an exclusion that now does nothing, without an error, and has to move to the replacement. A hit in \`rules/local/\` is a fork that may now duplicate the replacement.

To deprecate one of your own rules, set \`status: deprecated\`, update \`modified\`, add the replacement to \`related\`, and keep the file for a release or two so anyone searching for the old \`id\` finds an explanation instead of nothing.

## Modified dates

The \`modified\` field records the last change to a rule, and the specification lists when to update it: a changed title, detection, level or [log source](/docs/sources), or a change of status to \`deprecated\`. It's best to treat it as part of every pull request that touches those fields. It's the field your deprecation and promotion checks rely on, and it is how SigmaHQ's promotion script decides that a rule has been stable for long enough.

## Staged rollout

In shadow mode, count each rule's matches per day, the hosts and parent processes or users behind them, and how many you'd have acted on. Set a budget before you look at the numbers, as it's too easy to accept whatever the rule produces once you've invested in it. A reasonable starting point is that your \`high\` rule should average less than one alert a day across the estate after tuning, and a \`medium\` rule should produce matches you can review in a few minutes a day. A rule that misses its budget stays in shadow mode while you add filters, or it moves to a scheduled hunt instead of an alert.

Lowering a rule's \`level\` in your fork is also a legitimate outcome. Many upstream \`medium\` rules are better used as context for an investigation than as alerts in their own right, and the specification describes \`low\` as "notable event but rarely an incident". Record that decision in the rule rather than in a SIEM setting, so the next person can see it.

## Ownership and review

Every rule needs an owner who answers when it misfires, and every change needs a reviewer who didn't write it. GitHub and GitLab both support a \`CODEOWNERS\` file that assigns reviewers by path, which maps neatly onto the layout above. The detection team owns \`rules/local/\`, and the platform team owns \`pipelines/\`.

> [!WARNING] Filters need a second reviewer
> Changes to \`filters/\` should need a second detection engineer. A careless exclusion is the cheapest way to blind a rule, and it raises no error, so the rule goes quiet and looks well tuned.

For rules that page someone, a short written strategy helps you at 3 a.m. more than a perfect query does. [Scoring rules](/docs/principles/behaviour#scoring-rules) shows where the blind spots and the response go in the rule itself.

## Coverage mapping

Before you share an ATT&CK heat map, filter it by status and level so shadow rules don't count as coverage. [Test and measure rules](/docs/principles/testing#counting-rules-with-sigma-analyze) has the commands and the numbers worth reporting instead.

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
- [Detection Engineering Maturity Matrix (Kyle Bailey)](https://github.com/k-bailey/detection-engineering-maturity-matrix)
- [Splunk security_content](https://github.com/splunk/security_content)
- [Splunk attack_data](https://github.com/splunk/attack_data)
- [FireEye: Unauthorized access of FireEye red team tools (2020)](https://cloud.google.com/blog/topics/threat-intelligence/unauthorized-access-of-fireeye-red-team-tools)
- [Mandiant: red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures)
- [Elastic detection-rules](https://github.com/elastic/detection-rules)
- [Elastic: Rolling your own Detections as Code with Elastic Security](https://www.elastic.co/blog/detections-as-code-elastic-security)
- [Elastic Security Labs: Detections as Code timeline and new features](https://www.elastic.co/security-labs/detection-as-code-timeline-and-new-features)
`;export{e as default};
//# sourceMappingURL=managing-CVnqWfLB.js.map