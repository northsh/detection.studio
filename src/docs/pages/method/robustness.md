---
icon: shield
title: Robustness
description: Score rules by what the attacker can change, and document them well.
badges: ["process_access", "re", "scoring", "ADS"]
---

The [Pyramid of Pain](/docs/method) tells you that behaviour rules last longer than indicator rules, but it does not tell you how to judge a particular rule. Two rules can both claim to detect LSASS credential dumping while one of them breaks when the attacker renames a file and the other survives a complete change of tooling. To tell them apart you need to look at each field the rule depends on and ask who controls its value.

MITRE's Center for Threat-Informed Defense (CTID) turned that question into a method called [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/), first released in 2023. It scores each observable in a rule by how hard it is for an attacker to avoid producing it, and it combines those scores according to the rule's logic.

This page applies that method to Sigma rules and has you make a brittle rule harder to evade. It ends with how to document a rule so the next engineer knows what it covers and what it misses.

## Who controls the value

Summiting the Pyramid defines five [levels of analytic robustness](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/). Each level describes what the attacker has to change to avoid the observable. The level names below are from the current CTID documentation, and earlier releases used the names in brackets.

| Level | Name | Examples in Sigma fields | What the attacker changes |
| --- | --- | --- | --- |
| 5 | Invariant behaviours (core to technique) | Registry writes under `Schedule\TaskCache\Tree` for any scheduled task | The whole technique |
| 4 | Low-variance behaviours (core to some implementations) | `TargetImage` of `lsass.exe` with `GrantedAccess` of `0x1010` or `0x1410` | The implementation strategy |
| 3 | System-constrained interaction (core to pre-existing tools) | `TargetImage`, logon type, integrity level, `OriginalFileName` of a built-in binary | The target or the approach |
| 2 | Implementation, attacker-controlled (core to adversary-brought tools) | Command-line arguments of the attacker's own tool, tool-specific call traces | The tool's configuration |
| 1 | Ephemeral | `Hashes`, `Image`, IP addresses, domains, pipe names the attacker picks | A single value |

The model also has a second axis, which CTID calls event robustness, for where in the operating system the event is generated. Host events fall into three columns: application (A), user-mode (U) and kernel-mode (K). An attacker can sometimes avoid a user-mode sensor by calling lower-level functions or making system calls directly, so a kernel-mode source is harder to evade. CTID places [Sysmon](/docs/sources) event ID 10 (process access) in the user-mode column, so a rule built on it scores at best `4U` or `5U`. A full score is written as the level and the column together.

### The same field at different levels

A field name alone does not decide the level. CTID's own example is `Image` against `TargetImage`. The `Image` of a process the attacker starts is Level 1, because they can rename the file to anything. The `TargetImage` of a process access event is Level 3 when the attacker must interact with that particular system process, because they cannot rename `lsass.exe` and still get its credentials.

`OriginalFileName` shows the same split. For a built-in Windows binary such as `rundll32.exe`, the attacker cannot change the version resource without breaking the signature, so the field is a dependable Level 3 observable. For Mimikatz, which the attacker brings and can rebuild, the same field is at best Level 2, because editing the version resource before compiling is easy.

## Scoring a Sigma rule

Scoring starts with the individual fields and then follows the rule's `condition`. CTID gives the rules for [combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/), and they map directly to Sigma.

| Logic in the rule | Score | Reason |
| --- | --- | --- |
| `A and B`, including several fields in one selection | The lower of A and B | The attacker only needs to avoid one of them |
| `A or B`, including a list of values or `1 of selection_*` | The higher of A and B | The attacker has to avoid both |
| `not filter` | Scored on its own | The filter shows where the attacker could hide, not what the rule detects |

The first rule has the biggest practical effect, and it is easy to break by accident. MITRE's CAR analytic for Mimikatz ([CAR-2019-04-004](https://car.mitre.org/analytics/CAR-2019-04-004)) checks LSASS access masks and also requires a `CallTrace` that matches the default build of Mimikatz. CTID scores the mask check at `4U` and the call trace at `2U`. Because the two are joined with `and`, the whole analytic scores `2U`, and CTID's improved version removes the call trace.

> [!WARNING] Precision can cost robustness
> Every extra condition you add with `and` to make a rule more precise can lower its robustness to that condition's level. Score a rule again after each tuning change, not only when it is written.

Applied to the three rules on the [Pyramid of Pain page](/docs/method), the scores come out as follows.

| Rule | Fields | Score |
| --- | --- | --- |
| Known Mimikatz build by hash | `Hashes` | 1 |
| Mimikatz execution | `OriginalFileName` or `CommandLine` of an adversary-brought tool | 2 |
| LSASS memory read access | `TargetImage` and specific `GrantedAccess` masks, with a filter | 4U |

## Why command-line strings break

Most Sigma rules in the wild match `CommandLine|contains` on tool names and switches. They are easy to write and easy to read, and for built-in Windows tools they can last well, because the tool's syntax is fixed by Microsoft. For tools the attacker brings, the command line is whatever the attacker types, and it often carries less of the attack than it seems.

The [SigmaHQ rule for ProcDump dumping LSASS](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_lsass.yml) is a good example. It looks for one of ProcDump's dump switches and for a process name that starts with `ls`, `keyiso` or `samss`.

```yaml [rules/procdump-lsass.yml]
detection:
  selection_flags:
    CommandLine|contains|windash:
      - ' -ma '
      - ' -mm '
      - ' -mp '
  selection_process:
    CommandLine|contains:
      - ' ls'
      - ' keyiso'
      - ' samss'
  condition: all of selection_*
```

The rule is careful. It uses `windash` so that `/ma` matches as well as `-ma`, and it does not check `Image`, so renaming ProcDump makes no difference. It still depends on the attacker naming the target on the command line. ProcDump accepts a process ID in place of a name, so `procdump -ma 692 out.dmp` dumps the same process without the string `ls` anywhere in the command line. The rule is a reasonable Level 2 detection of one tool, and it should not be the only LSASS dumping rule you have.

## Below the tool

Jared Atkinson and the SpecterOps detection team describe a tool as an abstraction over the attacker's capability. Their ["On Detection" series](https://specterops.io/blog/2022/07/19/on-detection-tactical-to-functional/) follows Mimikatz's `sekurlsa::logonPasswords` down to a sequence of functions: `NtQuerySystemInformation` to find the LSASS process, `OpenProcess` to get a handle to it, and `ReadProcessMemory` to read the credentials.

That chain is the useful part for a detection engineer. The command line describes the top layer, which the attacker controls completely. `OpenProcess` sits several layers lower and is shared by every tool that reads LSASS through the documented route, and it is the call that produces Sysmon's process access event. Drawing a map like this for a technique, from tools down to the functions they share, is the most reliable way to find an observable that sits high on the pyramid.

> [!FIELD] SpecterOps, 2020
> The [Capability Abstraction](https://specterops.io/blog/2020/02/06/capability-abstraction/) post mapped Kerberoasting from Invoke-Kerberoast and Rubeus down through managed code, Windows API calls and the network protocol. The two tools look nothing alike on a command line but meet at the same lower layers, and a detection written there covers both and the next tool too.

## Rights, not numbers

The behaviour rule on the previous page matched a short list of exact `GrantedAccess` values. That list came from the access masks Mimikatz requests, which is why CTID puts it at Level 4, core to some implementations, rather than Level 5. A tool that asks for a different combination of rights reads LSASS memory just as well and is not caught.

The rule below is that list, with the same EDR exclusion. The events add two dumpers that request different rights. Before reading on, try to make the rule catch every access that can read LSASS memory, without listing more masks. The access right that allows reading memory is `PROCESS_VM_READ`, which is `0x0010`.

```sigma live targets="splunk,esql@ecs_windows" focus="8-12"
title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
  filter_main_edr:
    SourceImage: 'C:\Program Files\Contoso\EDR\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Mimikatz", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "full access", "SourceImage": "C:\\ProgramData\\svc\\health.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "extra rights", "SourceImage": "C:\\Users\\Public\\dbg.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "EDR agent", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "query only", "SourceImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "query and sync", "SourceImage": "C:\\Program Files\\Contoso\\Backup\\backup-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x101400"}
]
```

The process asking for full access (`0x1fffff`) and the one asking for `0x1418` both read memory, and neither is in the list. The inventory and backup agents ask only for query rights, which cannot read memory, and they should stay quiet.

> [!FIELD] Microsoft Defender research, 2019
> Microsoft described [modelling memory reads from lsass.exe](https://www.microsoft.com/en-us/security/blog/2019/05/09/detecting-credential-theft-through-memory-access-modelling-with-microsoft-defender-atp/) by their number and size, which it found highly predictable for credential theft. The approach catches many dumping tools without a signature for any of them. The bit test in the next section follows the same idea on a smaller scale, describing what every dumper must do rather than what one tool looks like.

### Matching the bit

`GrantedAccess` is a bit mask written as a hex string. `0x1010` is `0x1000` (`PROCESS_QUERY_LIMITED_INFORMATION`) plus `0x0010` (`PROCESS_VM_READ`). The memory-read bit is the lowest bit of the second-to-last hex digit, so it is set whenever that digit is odd: `1`, `3`, `5`, `7`, `9`, `b`, `d` or `f`. Sigma has no bitwise operator, but a regular expression can test that one digit.

```sigma live targets="splunk,esql@ecs_windows" focus="8"
title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|re|i: '^0x[0-9a-f]*[13579bdf][0-9a-f]$'
  filter_main_edr:
    SourceImage: 'C:\Program Files\Contoso\EDR\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "Mimikatz", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "full access", "SourceImage": "C:\\ProgramData\\svc\\health.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "extra rights", "SourceImage": "C:\\Users\\Public\\dbg.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "EDR agent", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "query only", "SourceImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "query and sync", "SourceImage": "C:\\Program Files\\Contoso\\Backup\\backup-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x101400"}
]
```

All six events now behave as expected. The rule asks the question the technique depends on, which is whether the process was allowed to read LSASS memory, instead of whether it used one tool's favourite numbers.

Compare the [Splunk](/docs/splunk) and [ES|QL](/docs/elastic) tabs. Both backends support regular expressions on this field, and the ES|QL backend rewrote the case-insensitive flag into explicit character classes.

> [!TIP] No regular expressions in your SIEM
> SigmaHQ's rule for [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) expresses the same idea as a list of `GrantedAccess|endswith` values such as `10`, `30` and `50`. It is longer but converts on every backend.

## Precision and robustness

The new rule is harder to evade and also much noisier. CTID's own field testing found that most benign access to LSASS uses the full-access mask `0x1fffff`, while `0x1010` and `0x1410` are rare. That is exactly why their improved analytic keeps those two masks and accepts that it will miss other implementations. A rule that includes full access will fire on every security product, backup agent and installer that opens LSASS, and in a large estate that can be hundreds of events a day before tuning.

CTID defines a robust detection as one that is accurate and resists evasion over time, and accuracy includes precision. A rule that nobody can triage does not meet that definition, however hard it is to evade.

The practical answer is to run both rules. Keep the exact-mask rule as a `high` alert, because it is precise enough to page someone. Run the bit-mask rule as a `medium` or hunting rule, review its results by `SourceImage` for a few weeks, and move each legitimate product into a [filter file](/docs/pipelines/filters) as you confirm it. Once the filters are in place, the bit-mask rule can take over as the alert.

Filters affect the score as well. CTID scores a filter on its own, by how hard it would be for the attacker to match it. A filter on a full program path is Level 1, because an administrator can write a file anywhere, while a filter on the account that runs the process (`SourceUser`) is Level 3. CTID chose to exclude `NT AUTHORITY\SYSTEM` in its improved LSASS analytic and accepted the gap that creates. Write down which choice you made and why, because the next engineer will need to know.

## Scoring your own rules

You do not need special tooling to apply this. Work through a rule with the following questions and note the answers in the rule's description.

<Steps>

### List the observables

Write down every field the detection uses, including those in filters. For each, note whether the value comes from the attacker, from the attacker's tool, from the operating system or from the target.

### Give each a level

Use the table at the top of this page. A value the attacker types or chooses is Level 1 or 2. A value imposed by Windows or by the target system is Level 3 or higher. A behaviour that every known implementation must perform is Level 5.

### Follow the condition

Selections joined by `and` drop to the lowest level among them. Alternatives joined by `or` rise to the highest. Score filters separately and record them as known gaps.

### Note the event source

Record the column (application, user-mode or kernel-mode) and the log that feeds it. A Level 4 rule on a log you do not collect scores nothing.

</Steps>

If you hold rules in a repository, consider recording the result as a custom field, for example `robustness: 4U`. The Sigma specification allows arbitrary custom fields, and pySigma keeps them as custom attributes, so the score can travel with the rule. Check first whether your CI validators reject unknown fields.

## Documenting the strategy

A rule that scores well can still fail in production if the analyst who receives the alert does not know what it means or what it misses. Palantir's incident response team published the [Alerting and Detection Strategy (ADS) framework](https://github.com/palantir/alerting-detection-strategy-framework) for this reason. It requires nine sections for every alert before it goes to production: goal, categorization, strategy abstract, technical context, blind spots and assumptions, [false positives](/docs/testing), validation, priority and response.

> [!FIELD] Palantir, 2017
> Palantir's [ADS repository](https://github.com/palantir/alerting-detection-strategy-framework) explains why the framework exists. Alerts had reached production without documentation or peer review, and some gained a reputation for low quality that led to alert fatigue and apathy among responders.

Most of those sections already have a home in a Sigma rule. The table shows where each one fits, and the rule after it shows them filled in for the LSASS detection.

| ADS section | Sigma field | What to write |
| --- | --- | --- |
| Goal | `title`, first line of `description` | The behaviour the rule detects, in one plain sentence |
| Categorization | `tags` | ATT&CK tactic and technique IDs |
| Strategy abstract | `description` | How the rule works, in a few sentences |
| Technical context | `description`, `references` | What the fields mean and links to the research |
| Blind spots and assumptions | `description`, or a custom field | What the rule misses and what it depends on, including its robustness score |
| False positives | `falsepositives` | Each known benign source, named |
| Validation | Test events, `references` | How to trigger a true positive, such as an [Atomic Red Team test](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md) |
| Priority | `level` | How urgent an alert is |
| Response | A custom field or a link in `references` | The runbook for the analyst |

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

The description reads like a short ADS, and the analyst sees it next to the alert. The EDR exclusion has moved out of the rule into a filter file, so the rule itself describes the attack and the filter describes your environment. The `robustness` field is a custom field, and the `falsepositives` list names real products rather than saying "unknown", which tells the analyst what to check first.

## References

- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [Summiting the Pyramid: Summiting levels](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/)
- [Summiting the Pyramid: Combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/)
- [Summiting the Pyramid: LSASS memory analytic](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/analytics/lsass_memory/)
- [SpecterOps: Capability Abstraction](https://specterops.io/blog/2020/02/06/capability-abstraction/)
- [SpecterOps: On Detection, Tactical to Functional](https://specterops.io/blog/2022/07/19/on-detection-tactical-to-functional/)
- [Microsoft: Detecting credential theft through memory access modelling (2019)](https://www.microsoft.com/en-us/security/blog/2019/05/09/detecting-credential-theft-through-memory-access-modelling-with-microsoft-defender-atp/)
- [Atomic Red Team: T1003.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [MITRE CAR-2019-04-004: Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- [SigmaHQ: ProcDump LSASS dump rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_lsass.yml)
- [SigmaHQ: Suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml)
- [Sigma specification: rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
