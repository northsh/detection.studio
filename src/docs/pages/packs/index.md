---
icon: book
title: Rule packs
description: Pick a SigmaHQ release package, pull it in, and tune it without editing it.
badges: ["SigmaHQ", "releases", "filters"]
---

The [SigmaHQ repository](https://github.com/SigmaHQ/sigma) holds more than 3,000 detection rules, and most teams meet Sigma by downloading all of them at once. That is the fastest way to bury an alert queue. The rules were written by hundreds of people for many different environments, and a rule that is quiet in one network can fire hundreds of times a day in the next because of one management tool.

The way out is to start with a small, trusted subset, deploy it, tune it, and then widen it one step at a time. SigmaHQ helps with this by publishing pre-built packages that cut the repository by rule status and level.

This page explains which package to start with and why, and how to bring the rules in at a pinned version. It ends with silencing a noisy upstream rule without touching the upstream file.

## What SigmaHQ ships

The repository is split into folders by rule type, and the type tells you how a rule is meant to be used. Generic rules in `rules/` describe a technique and should keep working for years. Emerging threat rules describe one campaign, exploit or malware family, so they are precise but lose value as the threat fades. Threat hunting rules are deliberately broad and are written as a starting point for an analyst, not as alerts.

| Folder | What it holds | Alert on it? |
| --- | --- | --- |
| `rules/` | Generic rules that detect a technique or behaviour, whoever uses it | Yes, by status and level |
| `rules-emerging-threats/` | Rules for specific exploits, malware and threat actors, filed by year under `Exploits/`, `Malware/` and `TA/` | Yes, with review |
| `rules-threat-hunting/` | Broad rules meant as hunting leads, mostly `low` and `medium` | No, run them as scheduled hunts |
| `rules-placeholder/` | Templates whose values (for example `%Administrators%`) are filled in at conversion time | Only after you supply the values |
| `rules-compliance/` | Rules for compliance checks such as CIS or NIST controls (only a handful today) | Your call |
| `rules-dfir/` | Reserved for forensic rules, currently empty | Not yet |
| `deprecated/` | Rules replaced or covered by another rule, with a summary in `deprecated.csv` | No |
| `unsupported/` | Rules that cannot be used as written, often because of the old aggregation syntax | No |

Two further fields decide where a rule sits inside a folder. The `status` field says how much the rule has been tested (`experimental`, `test` or `stable`, plus `deprecated` and `unsupported`), and `level` says how urgently a match should be reviewed, from `informational` up to `critical`. The [specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#level) is explicit that `high` and `critical` matches should lead to an immediate review, while `low` and `medium` are mostly informative. Every new SigmaHQ rule starts as `experimental`.

## Release packages

Each SigmaHQ release is tagged with its date in the form `rYYYY-MM-DD`, and recent releases have come every one to three months. Every release on the [releases page](https://github.com/SigmaHQ/sigma/releases/latest) carries five ZIP files. The release workflow builds them by running the repository's own packaging script with these settings:

| Package | File | Status | Level | Folders |
| --- | --- | --- | --- | --- |
| Core | `sigma_core.zip` | `test`, `stable` | `high`, `critical` | `rules/` |
| Core+ | `sigma_core+.zip` | `test`, `stable` | `medium` and up | `rules/` |
| Core++ | `sigma_core++.zip` | `experimental` and up | `medium` and up | `rules/` |
| Emerging threats add-on | `sigma_emerging_threats_addon.zip` | `experimental` and up | `medium` and up | `rules-emerging-threats/` |
| All rules | `sigma_all_rules.zip` | `experimental` and up | `medium` and up | `rules/` and `rules-emerging-threats/` |

Three things are missing from every package, and the omissions are deliberate. No package contains `low` or `informational` rules, no package contains the threat hunting, placeholder or compliance folders, and despite its name the "All rules" package is not every rule. The [package notes](https://github.com/SigmaHQ/sigma/blob/master/Releases.md) say SigmaHQ does not recommend alerting on anything outside these packages.

> [!NOTE] `test`, not `testing`
> The package notes describe Core as status "testing", but the status value in rules and in the packaging script is `test`. Use `test` in your own tooling.

## Choosing a starting pack

Start with Core and nothing else, even if your team feels ready for more. Core rules have been in the repository long enough to reach `test` or `stable`, and they are rated `high` or `critical`, which means their authors expect a match to be worth an analyst's time. A Core deployment that produces a manageable queue tells you that your [log sources](/docs/sources), field mappings and pipelines work. A Core+ deployment that produces 400 alerts on day one tells you nothing, because you cannot separate mapping problems from genuinely noisy rules.

Before you deploy even Core, drop the rules for log sources you do not collect. A rule for `product: windows, category: registry_set` converts without complaint into a query against an index that has no registry events. It then sits in your SIEM looking like coverage while matching nothing. Group the rules by `logsource`, compare the list with what your SIEM receives, and keep only the matches.

> [!FIELD] CISA and FBI, 2023
> In the Storm-0558 intrusion, a US agency spotted the attacker through Exchange Online `MailItemsAccessed` audit events, which at the time needed a premium licence. The joint [advisory AA23-193A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a) said the agencies knew of no other logs that would have caught the activity. A rule pack cannot help with a log you do not have, so check what your licences and audit settings produce.

Widen in this order, and give each step a few weeks of tuning before the next:

1. **Core**, restricted to log sources you collect.
2. **Emerging threats add-on.** These rules are narrow and rarely noisy, and they matter most in the weeks after a disclosure, so adding them early is cheap.
3. **Core+, one rule at a time.** The `medium` rules are where tuning work lives. Review each one against a few weeks of your own data before you enable it, rather than importing the whole package.
4. **Core++ in shadow mode only.** Run `experimental` rules where their matches are recorded but nobody is paged, and promote individual rules once you have measured them. The [managing detections page](/docs/packs/managing) shows how.

> [!FIELD] SigmaHQ, 2021
> SigmaHQ's generic [Log4Shell rule](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml) is dated 10 December 2021, within days of the disclosure, and was last modified in February 2022. Its keyword list covers [obfuscated](/docs/deeper/obfuscation) lookups such as `${${lower:j}ndi:`, which attackers used to get past the first naive filters. Emerging threat rules are worth the most in exactly that window, which is why they come second in this list.

## Building your own package

If none of the five packages fits, build your own. The packaging script is in the repository, and its options take either a list or a minimum for status and level. This command rebuilds Core from a checkout of a release tag:

```bash
git clone --branch r2026-07-01 --depth 1 https://github.com/SigmaHQ/sigma.git
cd sigma
python3 tests/sigma-package-release.py \
  --min-status test --min-level high \
  --rule-types generic --outfile sigma-custom.zip
```

The rule types are `generic` (also `core` or `rules`), `et` (`emerging-threats`) and `th` (`threat-hunting`). The example in the package notes uses `--min-status testing` and `--types`, which the script rejects, so copy the flags above instead.

You can also enforce the same gate at conversion time, which is useful when the rules come from several places. A [pySigma processing pipeline](/docs/pipelines) can refuse any rule below a given status or level with a `rule_failure` transformation and a `rule_attribute` condition. Run `sigma convert` with `-s` (`--skip-unsupported`) and the refused rules are listed as ignored instead of stopping the run.

```yaml [pipelines/production-gate.yml]
name: Production gate
priority: 10
transformations:
  - id: block_experimental
    type: rule_failure
    message: Rule status is below test
    rule_conditions:
      - type: rule_attribute
        attribute: status
        op: lt
        value: test
  - id: block_low_levels
    type: rule_failure
    message: Rule level is below high
    rule_conditions:
      - type: rule_attribute
        attribute: level
        op: lt
        value: high
```

```bash
sigma convert -t splunk -p splunk_windows -p pipelines/production-gate.yml -s rules/
```

The gate has an advantage over a pre-built ZIP: it applies to your own rules too, so a rule you wrote last week cannot reach production while it is still marked `experimental`.

## Pulling rules in

There are three common ways to get SigmaHQ rules into your detection repository, and the right one depends on how much history and automation you want.

| Method | How | Good for |
| --- | --- | --- |
| Release ZIP | Download a package from the release page and unzip it into `rules/upstream/` | Small teams, and anyone who wants exactly what SigmaHQ curated |
| Git submodule | `git submodule add https://github.com/SigmaHQ/sigma.git vendor/sigma`, then check out a release tag | Teams who want `git diff` between releases and a pinned commit in history |
| Sparse checkout | `git clone --filter=blob:none --sparse`, then `git sparse-checkout set rules/windows rules-emerging-threats` | Large repositories that only need a few folders |

Whichever you choose, pin a release tag and never track `master`. A pinned tag makes every upgrade a deliberate change that goes through review, and it means the rules in production are exactly the rules in your repository. With a submodule, pinning is one command:

```bash
git -C vendor/sigma fetch --tags
git -C vendor/sigma checkout r2026-07-01
git add vendor/sigma
git commit -m "Pin SigmaHQ rules to r2026-07-01"
```

## Updating to a new release

An upgrade is a code review, not a download. Between two releases, rules are added, rewritten, promoted from `experimental` to `test`, and moved to `deprecated/`. Each of those can change your alert volume, so look at the difference before you merge it. With a submodule, git shows it directly:

```bash
cd vendor/sigma
git diff --stat r2026-04-01 r2026-07-01 -- rules/ rules-emerging-threats/
git diff --name-status r2026-04-01 r2026-07-01 -- deprecated/
```

Pay most attention to three kinds of change. Rules that moved into `deprecated/` disappear from the release packages, so a rule you relied on can vanish silently, and you need to find its replacement before you upgrade. Rules whose `detection` block changed may now match more, and their `modified` date tells you which ones to check. Rules promoted from `experimental` to `test` move into packages such as Core+, so if you select rules by package or by a status gate, they start alerting without anyone having written a line of code.

Run the new release against your stored test events, and against a week of real data if your SIEM allows it, before you deploy. The [testing page](/docs/testing) covers how to keep those events alongside the rules.

## Tuning without editing upstream

Once the rules are in, the first instinct is to open a noisy rule and add an exclusion to it. Resist it. The moment you edit an upstream file, every future release has to be merged by hand into your copy, and most teams eventually stop upgrading. Keep upstream rules byte-for-byte identical to the release, and put your environment's exceptions in [Sigma filters](/docs/pipelines/filters), which name the rules they apply to by `id`.

> [!FIELD] CISA, NSA, FBI and partners, 2024
> The joint guidance on [living off the land techniques](https://www.cisa.gov/resources-tools/resources/identifying-and-mitigating-living-land-techniques), written after the Volt Typhoon intrusions, found that many organisations lack baselines of normal administrative activity. Without one, a rule on an admin tool such as PsExec cannot tell your patching job from an attacker, and each filter you write is a piece of that baseline.

The rule below is SigmaHQ's own PsExec rule (`730fc21b-eaff-474b-ad23-90fd265d4988`), with its references and regression test path trimmed for space. It is a `medium` rule, so it ships in Core+ but not in Core, and its listed false positive is "Administrative scripts". In this environment, a patch orchestration tool runs PsExec every night from two patching servers as the service account `svc_patch`. The filter was written when there was only one patching server, `PATCH01`, and `PATCH02` was added last month.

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
  {"_expect": true, "_note": "attacker", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "renamed copy", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "PATCH01 job", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0142 -s C:\\Patch\\install.cmd"},
  {"_expect": false, "_note": "PATCH02 job", "Computer": "PATCH02", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0187 -s C:\\Patch\\install.cmd"},
  {"_expect": true, "_note": "stolen account", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\DC01 -s cmd.exe"}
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

The first two events are what the rule is for: an interactive user running PsExec against a file server, once under its own name and once renamed to `svc.exe`, which the `OriginalFileName` check still catches. The `PATCH01` job is excluded by the filter. The `PATCH02` job is the same job from the new server, and it shows in red because the filter only names `PATCH01`.

Before reading on, open the filter tab and fix it so that the `PATCH02` job is excluded and every other event still behaves as expected. The last event matters here. It is `svc_patch` running PsExec on `PATCH01` against a domain controller, but from `cmd.exe` rather than from the orchestrator, which is what an attacker who stole the service account's password would do.

## The tuned filter

The fix is to turn `Computer` into a list. Sigma treats a list of values as "any of these", while the separate fields in the selection must all match, so the filter now reads "one of the two patching servers, and the patch account, and the orchestrator as parent".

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
  {"_expect": true, "_note": "attacker", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "renamed copy", "Computer": "WS-0142", "User": "CONTOSO\\jsmith", "Image": "C:\\ProgramData\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "PATCH01 job", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0142 -s C:\\Patch\\install.cmd"},
  {"_expect": false, "_note": "PATCH02 job", "Computer": "PATCH02", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Program Files\\Contoso\\Patch\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\WS-0187 -s C:\\Patch\\install.cmd"},
  {"_expect": true, "_note": "stolen account", "Computer": "PATCH01", "User": "CONTOSO\\svc_patch", "Image": "C:\\Tools\\Sysinternals\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\DC01 -s cmd.exe"}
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

The upstream rule is still exactly as SigmaHQ published it, so the next release can replace it without a merge. The exception lives in one reviewed file, and when a third patching server arrives, the change is a one-line pull request that names the server.

A host list in a filter goes stale, and that is the trade-off for keeping it readable. If your SIEM has a lookup table or an asset group for patching servers, a [processing pipeline](/docs/pipelines/scope) can replace the list with a lookup, so new servers are covered as soon as the asset inventory knows about them.

> [!TIP] Tune the noisiest rules first
> After a week in production, sort your rules by alert count. A handful of rules usually produce most of the volume, and one filter each for the top five does more for the queue than reviewing every rule in the pack.

## References

- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [SigmaHQ release packages (Releases.md)](https://github.com/SigmaHQ/sigma/blob/master/Releases.md)
- [SigmaHQ release workflow](https://github.com/SigmaHQ/sigma/blob/master/.github/workflows/release.yml)
- [Packaging script: tests/sigma-package-release.py](https://github.com/SigmaHQ/sigma/blob/master/tests/sigma-package-release.py)
- [Introducing Sigma rule packages and releases](https://medium.com/sigma-hq/introducing-sigma-rule-packages-releases-76043ce42e81)
- [Sigma rules specification: status and level](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [pySigma processing conditions](https://github.com/SigmaHQ/pySigma/blob/main/sigma/processing/conditions/rule.py)
- [SigmaHQ: Psexec Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_psexec_execution.yml)
- [SigmaHQ: Log4j RCE CVE-2021-44228 Generic](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml)
- [CISA AA23-193A: Enhanced monitoring to detect APT activity targeting Outlook Online](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a)
- [CISA and partners: Identifying and mitigating living off the land techniques (2024)](https://www.cisa.gov/resources-tools/resources/identifying-and-mitigating-living-land-techniques)
