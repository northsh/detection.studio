---
icon: target
title: Scoring rules
description: Score a rule by who controls each field it reads, layer rules by cost, and document the score in the rule.
badges: ["scoring", "robustness", "ADS"]
---

Two rules for the same technique can differ by years in how long they keep working. Scoring each field by who controls its value tells you which rule an attacker can step around, before an attacker shows you. The examples continue the LSASS rules from the [Pyramid of Pain](/docs/method).

> [!TIP] Do this
> 1. Give every field a level by who controls its value. Fields joined with `and` take the lowest level, alternatives joined with `or` take the highest.
> 2. Write the score and the blind spots into the rule (`robustness: 4U`, `falsepositives`), and keep environment exclusions in a [filter file](/docs/pipelines/filters).

## Scoring a rule

MITRE CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/) scores each field by what the attacker must change to avoid producing it. The level names are from the current [levels page](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/).

| Level | Name | Examples in Sigma fields |
| --- | --- | --- |
| 5 | Invariant behaviours | Registry writes under `Schedule\TaskCache\Tree` for any scheduled task |
| 4 | Low-variance behaviours | `TargetImage` of `lsass.exe` with `GrantedAccess` of `0x1010` or `0x1410` |
| 3 | System-constrained interaction | `TargetImage`, logon type, `OriginalFileName` of a built-in binary |
| 2 | Attacker-controlled implementation | Arguments and `OriginalFileName` of the attacker's own tool |
| 1 | Ephemeral | `Hashes`, `Image`, IP addresses, domains, pipe names |

A second axis records where the event is generated: application (A), user-mode (U) or kernel-mode (K). CTID places Sysmon event ID 10 in the user-mode column, so a rule on it scores at best `4U`. A field name alone does not fix the level. `OriginalFileName` is Level 3 for `rundll32.exe`, whose signature breaks if edited, and Level 2 for Mimikatz, which the attacker rebuilds.

Follow the `condition` to [combine the scores](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/).

| Logic in the rule | Score |
| --- | --- |
| `A and B`, including several fields in one selection | The lower of A and B |
| `A or B`, including value lists and `1 of selection_*` | The higher of A and B |
| `not filter` | Scored on its own, as a known gap |

The `and` rule bites during tuning. MITRE's CAR analytic adds a Mimikatz-specific `CallTrace` (`2U`) to its mask check (`4U`), so the whole analytic scores `2U`. Score a rule again after every tuning change. The three rules above score 1, 2 and `4U`.

Command-line rules for attacker tools sit at Level 2 even when they are careful. SigmaHQ's [ProcDump LSASS rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_lsass.yml) uses `windash` and ignores `Image`, yet `procdump -ma 692 out.dmp` names LSASS by process ID and passes it. SpecterOps' ["On Detection" series](https://specterops.io/blog/2022/07/19/on-detection-tactical-to-functional/) shows why the behaviour rule holds: every tool reaches `OpenProcess`, which is the call that produces event ID 10.

## Layering the three

| | Indicator rule | Tool rule | Behaviour rule |
| --- | --- | --- | --- |
| Cost to write | Minutes | An hour | Days |
| False positives | Almost none | Few | Many until tuned |
| Useful lifetime | Days to weeks | Until the tool changes | Until the technique changes |
| Attacker's cost to evade | Recompile or move server | Rename, edit, or switch tool | Find a different technique |
| Best home | Lookups and retro-hunts | High-precision alerts | Core detections and hunts |

The layers feed each other. A behaviour alert on a new tool yields an IOC and maybe a tool rule. An IOC hit on an unseen binary points at the behaviour rule that should have caught it, and a miss there is a gap to fix. [Test events](/docs/first-rule#prove-it-with-events) that include the attacker's next move, as on this page, show which layer a rule belongs to.

## Documenting the rule

Palantir's [Alerting and Detection Strategy (ADS) framework](https://github.com/palantir/alerting-detection-strategy-framework) exists because undocumented alerts reached production and bred alert fatigue. Most of its sections already fit a Sigma rule.

| ADS section | Sigma field |
| --- | --- |
| Goal, strategy, technical context | `title`, `description`, `references` |
| Categorization | `tags` |
| Blind spots and robustness | `description`, custom `robustness` field |
| False positives | `falsepositives`, each product named |
| Validation | Test events, an [Atomic Red Team test](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md) |
| Priority and response | `level`, a runbook link in `references` |

```yaml [rules/lsass-memory-read.yml]
title: LSASS memory read access
id: 2f8b4c1e-7a3d-4e9b-8c6f-1d0a5e3b7c92
status: test
description: |
  Detects a process opening lsass.exe with the PROCESS_VM_READ right, which every
  tool needs in order to read credentials from LSASS memory with OpenProcess.
  The rule tests the 0x10 bit of GrantedAccess instead of listing masks, so it
  covers Mimikatz, ProcDump-style dumpers and unknown tools alike.
  Blind spots: dumping through a kernel driver, duplicating an existing handle,
  or reading a copy of LSASS made another way. Requires Sysmon event ID 10 with
  lsass.exe included as a target. Robustness 4U (Summiting the Pyramid).
references:
  - https://attack.mitre.org/techniques/T1003/001/
  - https://car.mitre.org/analytics/CAR-2019-04-004
  - https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md
  - https://wiki.contoso.com/soc/runbooks/lsass-access
author: Contoso detection team
date: 2026-12-18
tags:
  - attack.credential-access
  - attack.t1003.001
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|re|i: '^0x[0-9a-f]*[13579bdf][0-9a-f]$'
  condition: selection
falsepositives:
  - Contoso EDR sensor (excluded by filters/contoso-edr.yml)
  - Backup and antivirus products that scan LSASS
  - Administrators creating a dump with Task Manager while troubleshooting
level: medium
robustness: 4U
```

The EDR exclusion has moved to a filter file, so the rule describes the attack and the filter describes your environment. The Sigma specification allows custom fields such as `robustness`, but check that your CI validators accept them.

<Cards>
<Card title="Filters" icon="filter" href="/docs/pipelines#filters-for-exclusions">Keep exclusions for agents like the EDR sensor in one file.</Card>
<Card title="Testing rules" icon="test" href="/docs/first-rule#prove-it-with-events">Prove a rule catches the attack and ignores normal activity.</Card>
</Cards>

## References

- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [Summiting the Pyramid: Summiting levels](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/)
- [Summiting the Pyramid: Combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/)
- [Summiting the Pyramid: LSASS memory analytic](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/analytics/lsass_memory/)
- [SpecterOps: On Detection, Tactical to Functional](https://specterops.io/blog/2022/07/19/on-detection-tactical-to-functional/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [Sigma specification: rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
