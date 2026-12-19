---
icon: target
title: The Pyramid of Pain
description: How indicator, tool and behaviour rules differ in lifetime, shown on one LSASS dumping attack.
badges: ["IOCs", "behaviour", "T1003.001"]
---

Every rule you write picks something to look for, and that choice decides how long the rule stays useful. Your hash rule is exact, and it stops working the moment the attacker recompiles. A behaviour rule can survive new tools for years, but it also fires on administrators and security products until you tune it, so you pay for its lifetime in triage.

To see the trade-off on one attack, you'll detect LSASS (Local Security Authority Subsystem Service) credential dumping three ways on this page, by hash, by tool and by behaviour. [Scoring rules](#scoring-rules) at the end then turns the same idea into a number you can write into each rule.

> [!TIP] Do this
> 1. Build core coverage from behaviour rules. Add tool rules for the common tools.
> 2. Keep indicators of compromise (IOCs) in a lookup with an expiry date, out of the rule repository.

## The pyramid

David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) orders what you can detect by how much it costs the attacker to change. The lower the level, the cheaper the change, and the sooner your rule built on it breaks.

| Level | Fields in your logs | What breaks the rule |
| --- | --- | --- |
| Hash values | `Hashes`, `sha256` | One changed byte |
| IP addresses | `DestinationIp`, `src_ip` | A new server or VPN exit |
| Domain names | `QueryName`, `DestinationHostname` | A newly registered domain |
| Network and host artifacts | User agents, pipe names, registry paths | A config change in the tool |
| Tools | `OriginalFileName`, tool arguments, `Imphash` | A different tool |
| Tactics, techniques and procedures (TTPs) | Access rights, process lineage | Dropping the technique |

You'll know the bottom three levels as IOCs. They describe one attacker at one moment, so you'll find them useful in incident response and retro-hunts, but they go stale within weeks as standing detections.

> [!NOTE] Agent-driven intrusions age IOCs faster
> An [agent-driven intrusion](/docs/deeper/machine-speed) can rebuild its tooling and rotate its infrastructure for each target, which shortens the life of hash, network and tool rules further, so you should aim your core rules at techniques. Even then, fidelity varies inside a technique. The access-mask rule below is a TTP rule that still depends on one tool's habits, and only the read-bit rule after it covers the technique itself.

## An LSASS dump example

The attack is credential dumping from LSASS, [T1003.001](https://attack.mitre.org/techniques/T1003/001/). The attacker starts with an off-the-shelf Mimikatz binary. When that gets caught, they rebuild it under another file name, and after that they run it interactively so the command line shows only a path. Each section below writes the rule you'd try first at that stage, and shows which of the attacker's steps breaks it.

## Matching the hash

The easiest rule you can write comes straight from an incident report that lists the SHA256 of the Mimikatz build. [Sysmon](/docs/sources) writes all hashes into one `Hashes` field, so you need `contains`. The hash values here are invented.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="7-8"
title: Known Mimikatz build by hash
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Hashes|contains: 'SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker runs Mimikatz from the Downloads folder to dump logon passwords", "Image": "C:\\Users\\jsmith\\Downloads\\mimikatz.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": true, "_note": "An attacker renames the same Mimikatz build to wuauhelper.exe in Public", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": false, "_note": "An attacker runs a recompiled Mimikatz with new hashes under a renamed file", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=9A1F4C7E2B8D3A6F0E5C1B9D7A2E4F68,SHA256=D41E8B7A2C9F05E6B3A1D8C4F7E2093B5A6C1D8E4F7B2A9C0E3D6F1B8A5C4E27"},
  {"_expect": false, "_note": "A user checks their own privileges with whoami", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv", "Hashes": "MD5=7B2E4D6F8A0C1E3B5D7F9A1C3E5B7D90,SHA256=1C4E7A0D3F6B9E2C5A8D1F4B7E0A3C6F9B2E5D8A1C4F7B0E3D6A9C2F5B8E1D47"}
]
```

The rule catches the renamed copy, because renaming doesn't change the contents, but it misses the rebuild. You could add the new hash, but that only restarts a race the attacker wins every time. In the [Microsoft Defender](/docs/defender) tab you can see the converter turning the match into a lookup on Defender's own `SHA256` column.

### Keeping IOCs out of rules

Hash rules turn every threat feed update into a commit in your repository, and thousands of them are hard to review even though each carries a `status`, a `modified` date and `references`. If your SIEM can match against a list, you're better off keeping IOCs there, with an expiry on each entry. In Splunk you'd use lookups and an `inputlookup` subsearch, and in Elastic Security indicator match rules. Grafana Loki and plain Elasticsearch have no lookup tables, so on those an IOC rule is your practical option. Give it a review date and put it with your campaign rules, as SigmaHQ does in [`rules-emerging-threats`](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats).

## Matching the tool

One level up, you write a tool rule that looks for Mimikatz itself, through its `module::command` arguments such as `sekurlsa::` and its `OriginalFileName`, which comes from the version resource and survives a rename. That catches the rebuild, but the attacker can still edit the version resource or switch to another dumper.

> [!FIELD] Microsoft Threat Intelligence, 2022
> Between March and August 2022, Microsoft saw tracked actors dump LSASS with the `comsvcs.dll` MiniDump export, ProcDump's `-ma` switch, Task Manager and modified Mimikatz builds, as its [LSASS credential dumping post](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) describes. Only one of those four would trip a Mimikatz tool rule.

You should still keep tool rules in your alert queue as high-precision alerts, as you know which tool ran when one fires. Don't count them as coverage of the technique, though.

## Matching the behaviour

To cover the technique, you look at the one thing every dumper has to do. Every LSASS dumper must open `lsass.exe` with the right to read its memory, and Sysmon logs that request as [event ID 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess), Sigma's `process_access` category, with the granted rights in `GrantedAccess`. The rule below lists the masks Mimikatz requests, taken from MITRE's Cyber Analytics Repository ([CAR-2019-04-004](https://car.mitre.org/analytics/CAR-2019-04-004)), and excludes an endpoint detection and response (EDR) agent that reads LSASS as part of its job.

Your rule doesn't care about the tool's name, hash or arguments, so the renamed Mimikatz matches. Two dumpers that ask for different rights still slip past it, though. Before reading on, try to make the rule catch every access that can read LSASS memory without listing more masks. The memory-read right is `PROCESS_VM_READ`, which is `0x0010`.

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
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\ProgramData\\svc\\health.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\Users\\Public\\dbg.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\Program Files\\Contoso\\Backup\\backup-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x101400"}
]
```

> [!WARNING] Check that Sysmon logs LSASS access
> Sysmon records event ID 10 only for targets its configuration names. Check that `lsass.exe` is one of them before you trust the silence of this rule.

## Testing the read bit

The `GrantedAccess` field holds a hex bit mask, so `0x1010` is `0x1000` (`PROCESS_QUERY_LIMITED_INFORMATION`) plus `0x0010` (`PROCESS_VM_READ`). The read bit is set whenever the second-to-last hex digit is odd. Sigma has no bitwise operator, so you test that digit with a regular expression instead.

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
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\ProgramData\\svc\\health.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\Users\\Public\\dbg.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\Program Files\\Contoso\\Backup\\backup-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x101400"}
]
```

All six events now behave as expected, because the rule asks whether the process could read LSASS memory, whatever numbers one tool happens to prefer. In the [ES|QL](/docs/elastic) tab you'll see the backend rewrote the case-insensitive flag into explicit character classes. If your SIEM has no regular expressions, you can use SigmaHQ's [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) rule, which lists `GrantedAccess|endswith` values such as `10`, `30` and `50` instead.

These events are made up, so run the rule against your own logs and field names before you ship it, as [Testing in CI](/docs/ci) and [Prove it with events](/docs/first-rule#prove-it-with-events) show.

## Splitting the alerts

The bit rule is harder to evade, and it is also noisier. MITRE's Center for Threat-Informed Defense (CTID) found in field testing that most benign LSASS access uses full access (`0x1fffff`), while `0x1010` and `0x1410` are rare, so any rule of yours that includes full access fires on your EDR sensors, backup agents and installers.

That leaves you a choice about how to split the alerts. It's best to alert on the exact-mask rule first and run the bit rule as a hunt, reviewing its hits by `SourceImage` for a few weeks and adding each confirmed product to a [filter file](/docs/pipelines/filters). Once those filters settle, you can promote the bit rule to alerting.

> [!FIELD] Red Canary, 2023
> Red Canary's [LSASS Memory analysis](https://redcanary.com/threat-detection-report/techniques/lsass-memory/) recommends learning which tools access LSASS for legitimate reasons in your environment first, then alerting on deviations. It names cross-process events, which event ID 10 provides, as some of the best telemetry for this technique.

When you write those exclusions, key each one on a value the attacker can't produce, as [Choosing the key](/docs/method/baselines#choosing-the-key) explains.

### Brokered LSASS handles

Your exclusions for Windows binaries are where the read-bit rule leaks. [NanoDump](https://github.com/fortra/nanodump) can make the seclogon service open LSASS and hand it a duplicate handle (`--seclogon-duplicate`), or make `WerFault.exe` write the dump through SilentProcessExit (`--silent-process-exit`). Sysmon then shows `svchost.exe` or `WerFault.exe` as `SourceImage`, two processes you'd be tempted to filter. The seclogon route also asks for `0x14c0`, whose second-to-last digit is even, so the read-bit regex misses it.

SigmaHQ covers both routes with [Suspicious LSASS Access Via MalSecLogon](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_seclogon_access.yml), which wants `seclogon.dll` in `CallTrace`, and [Credential Dumping Attempt Via WerFault](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_werfault.yml). You should run them next to the bit rule and keep `svchost.exe` and `WerFault.exe` out of any LSASS filter that matches on name alone.

## Scoring rules

As the LSASS rules show, two of your rules for the same technique can differ by years in how long they keep working. Scoring each field tells you which rule an attacker can step around before a real attacker shows you. CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) gives each field a level by who controls its value.

| Level | Who controls the value | Examples in Sigma fields |
| --- | --- | --- |
| 5 | Fixed, any use of the technique produces it | Registry writes under `Schedule\TaskCache\Tree` |
| 4 | The technique, with few variations | `GrantedAccess` of `0x1010` or `0x1410` on `lsass.exe` |
| 3 | The operating system | Logon type, `OriginalFileName` of a built-in binary |
| 2 | The attacker's tool | Arguments, `OriginalFileName` of Mimikatz |
| 1 | The attacker, freely | `Hashes`, `Image`, IP addresses, domains, pipe names |

The same field can score differently depending on what it describes. `OriginalFileName` is level 3 for `rundll32.exe`, whose signature breaks if edited, and level 2 for Mimikatz, which the attacker rebuilds. Once you've given each field a level, follow the `condition` to [combine the scores](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/). Fields joined with `and` take the lowest level, and alternatives joined with `or` take the highest.

The `and` rule is the one that'll catch you out during tuning. MITRE's CAR analytic adds a Mimikatz-specific `CallTrace` (level 2) to its mask check (level 4), so the whole analytic scores 2. The three rules on this page score 1, 2 and 4, and every tuning change can move a score, so you should score the rule again after each one.

A score only helps if the next engineer can see it, so write the score and the blind spots into the rule itself. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) lists the sections a rule should carry, and most of them map to existing Sigma fields.

```yaml [rules/lsass-memory-read.yml]
description: |
  Detects a process opening lsass.exe with the PROCESS_VM_READ right.
  Blind spots: dumping through a kernel driver or a duplicated handle.
falsepositives:
  - Backup and antivirus products that scan LSASS
robustness: 4
```

You can add custom fields such as `robustness`, as the Sigma specification allows them, but check that your CI validators accept them before you add one to every rule. Your environment exclusions still go in a [filter file](/docs/pipelines/filters), so the rule describes the attack and the filter describes your fleet.

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [Summiting the Pyramid: Summiting levels](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/)
- [Summiting the Pyramid: Combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [MITRE CAR-2019-04-004: Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- [ATT&CK T1003.001: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks (2022)](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [Red Canary Threat Detection Report: LSASS Memory](https://redcanary.com/threat-detection-report/techniques/lsass-memory/)
- [Atomic Red Team: T1003.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md)
- [Sysmon event ID 10: ProcessAccess](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [SigmaHQ: ProcDump LSASS dump rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_lsass.yml)
- [SigmaHQ: Suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml)
- [SigmaHQ: Potential Credential Dumping Activity Via LSASS](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_memdump.yml)
- [SpecterOps: Capability Abstraction (2020)](https://specterops.io/blog/2020/02/06/capability-abstraction/)
- [Fortra: NanoDump handle and dump options](https://github.com/fortra/nanodump)
- [Elastic: LSASS handle access via MalSecLogon rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/credential_access_lsass_handle_via_malseclogon.toml)
