---
icon: target
title: Write against behaviour
description: Match what the attacker has to do on the host, so a renamed tool or an obfuscated command still fires the rule, and baseline it until it is quiet enough to page.
badges: ["IOCs", "behaviour", "baselines", "T1003.001"]
---

Principle 4 is to write rules against what the attacker has to do, such as opening the Local Security Authority Subsystem Service (LSASS) with read access, so a renamed tool or an obfuscated command still matches. A hash rule stops working the moment the attacker recompiles, and a tool-name rule stops when they rename the binary. A behaviour rule can survive new tools for years, but it also fires on administrators and security products until you baseline it, so you pay for its lifetime in triage.

This page detects LSASS credential dumping three ways, by hash, by tool and by behaviour, scores the rules, and then baselines a behaviour rule until it's quiet enough to page someone.

> [!TIP] Do this
> 1. Build core coverage from behaviour rules. Add tool rules for the common tools.
> 2. Keep indicators of compromise (IOCs) in a lookup with an expiry date, out of the rule repository.
> 3. [Baseline](#baselining-a-behaviour-rule) each behaviour rule before it alerts, by stack-counting it, approving what's normal in a filter file and alerting on the rest.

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

The rule catches the renamed copy, because renaming doesn't change the contents, but it misses the rebuild. You could add the new hash, but that only restarts a race the attacker wins every time. In the [Microsoft Defender](/docs/defender) tab the converter turns `Hashes|contains` into `SHA256 startswith`, as Defender keeps each hash in its own column.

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

```sigma live exercise targets="splunk,esql@ecs_windows" focus="8-12"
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

It's best to alert on the exact-mask rule first and run the bit rule as a hunt, stacking its hits by `SourceImage` for a few weeks and approving each confirmed product in a [filter file](/docs/pipelines/filters), as [Baselining a behaviour rule](#baselining-a-behaviour-rule) shows. Once those filters settle, you can promote the bit rule to alerting.

> [!FIELD] Red Canary, 2023
> Red Canary's [LSASS Memory analysis](https://redcanary.com/threat-detection-report/techniques/lsass-memory/) recommends learning which tools access LSASS for legitimate reasons in your environment first, then alerting on deviations. It names cross-process events, which event ID 10 provides, as some of the best telemetry for this technique.

### Brokered LSASS handles

Your exclusions for Windows binaries are where the read-bit rule leaks. [NanoDump](https://github.com/fortra/nanodump) can make the seclogon service open LSASS and hand it a duplicate handle (`--seclogon-duplicate`), or make `WerFault.exe` write the dump through SilentProcessExit (`--silent-process-exit`). Sysmon then shows `svchost.exe` or `WerFault.exe` as `SourceImage`, two processes you'd be tempted to filter. The seclogon route also asks for `0x14c0`, whose second-to-last digit is even, so the read-bit regex misses it.

SigmaHQ covers both routes with [Suspicious LSASS Access Via MalSecLogon](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_seclogon_access.yml), which wants `seclogon.dll` in `CallTrace`, and [Credential Dumping Attempt Via WerFault](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_werfault.yml). You should run them next to the bit rule and keep `svchost.exe` and `WerFault.exe` out of any LSASS filter that matches on name alone, as [Choosing the key](#choosing-the-key) explains.

## Scoring rules

Two rules for the same technique can differ by years in how long they keep working. Scoring each field tells you which rule an attacker can step around before a real attacker shows you. CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) gives each field a level by who controls its value.

| Level | Who controls the value | Examples in Sigma fields |
| --- | --- | --- |
| 5 | Fixed, any use of the technique produces it | Registry writes under `Schedule\TaskCache\Tree` |
| 4 | The technique, with few variations | `GrantedAccess` of `0x1010` or `0x1410` on `lsass.exe` |
| 3 | The operating system | Logon type, `OriginalFileName` of a built-in binary |
| 2 | The attacker's tool | Arguments, `OriginalFileName` of Mimikatz |
| 1 | The attacker, freely | `Hashes`, `Image`, IP addresses, domains, pipe names |

The same field can score differently depending on what it describes. `OriginalFileName` is level 3 for `rundll32.exe`, whose signature breaks if edited, and level 2 for Mimikatz, which the attacker rebuilds. Once you've given each field a level, follow the `condition` to [combine the scores](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/). Fields joined with `and` take the lowest level, and alternatives joined with `or` take the highest.

The `and` rule is the one that'll catch you out during tuning. MITRE's CAR analytic adds a Mimikatz-specific `CallTrace` (level 2) to its mask check (level 4), so the whole analytic scores 2. On this page the hash rule scores 1, a Mimikatz tool rule 2 and the access-mask rule 4. A tuning change can move a score, so score the rule again after each one.

A score only helps if the next engineer can see it, so write the score and the blind spots into the rule itself. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) lists the sections a rule should carry, and most of them map to existing Sigma fields.

```yaml [rules/lsass-memory-read.yml]
description: |
  Detects a process opening lsass.exe with the PROCESS_VM_READ right.
  Blind spots: dumping through a kernel driver or a duplicated handle.
falsepositives:
  - Backup and antivirus products that scan LSASS
robustness: 4
```

You can add custom fields such as `robustness`, as the Sigma specification allows them, but check that your CI validators accept them before you add one to every rule. Your environment exclusions go in a [filter file](/docs/pipelines/filters), so the rule describes the attack and the filter describes your fleet. The next section builds one.

## Baselining a behaviour rule

A behaviour rule makes no claim about which tool the attacker uses. It says "this behaviour, from anything outside the approved set", so it fires on a new loader, a renamed beacon or an agent that improvises its tooling. Most of your effort goes into deciding what belongs in the approved set, and your own fleet's data should drive that decision.

| Step | Example for `rundll32.exe` with no arguments |
| --- | --- |
| Pick a rare, attacker-shaped behaviour | Injection frameworks spawn it as a sacrificial process |
| Stack-count it by a key the attacker can't write | Parent path and account, over 35 days |
| Approve the normal rows in a filter file | The Contoso updater in `Program Files`, as `SYSTEM` |
| Alert on the rest at `high` | A copy of the updater in `ProgramData` |

### Stack-counting the fleet

`rundll32.exe` loads a DLL and calls the export named on its command line ([T1218.011](https://attack.mitre.org/techniques/T1218/011/)). Started without arguments it loads nothing, and SigmaHQ's [Rundll32 Execution Without CommandLine Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) ties that to Cobalt Strike beacons. Some legitimate software starts it this way too, so you hunt before you alert. The hand-written SPL below stacks by parent and counts hosts, and the tuning pages for [Splunk](/docs/splunk/tuning#hunting-in-splunk), [Sentinel](/docs/sentinel#filters-or-watchlists) and [Elastic](/docs/elastic/tuning#hunting-with-esql) run the same hunt in their own languages.

```spl
index=sysmon EventCode=1 OriginalFileName=RUNDLL32.EXE
  (CommandLine="*rundll32.exe" OR CommandLine="*rundll32.exe\"" OR CommandLine="*rundll32")
| stats count dc(host) AS hosts values(User) AS users BY ParentImage
| sort - hosts
```

On a 4,000-host fleet the result might look like this (the numbers are illustrative).

| ParentImage | Hosts | Users | Verdict |
| --- | --- | --- | --- |
| `C:\Program Files\Contoso\Updater\updater.exe` | 3,912 | `NT AUTHORITY\SYSTEM` | Approve |
| `C:\ProgramData\Contoso\Updater\updater.exe` | 2 | `NT AUTHORITY\SYSTEM` | Investigate |
| `C:\Users\Public\updater.exe` | 1 | `CONTOSO\alice` | Investigate |

The top row is the updater doing its job, and the long tail is where the incidents are.

### Approving by process name

Your first attempt approves the updater by name. The rule keys on `OriginalFileName` as well as `Image`, so a renamed copy of rundll32 still matches ([renamed binaries](/docs/deeper/renamed) covers why).

```sigma live exercise targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="10-14"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\Users\\Public\\updater.exe", "User": "CONTOSO\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\Windows\\SysWOW64\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\"C:\\Windows\\SysWOW64\\rundll32.exe\"", "ParentImage": "C:\\Program Files\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\Windows\\explorer.exe", "User": "CONTOSO\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\ProgramData\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"}
]
```
```yaml filter focus="9-11"
title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage|endswith: '\updater.exe'
  condition: not selection
```

Only two of four events behave as expected. Both long-tail entries from the hunt pass the filter, because anyone can name a file `updater.exe` and put it anywhere. Before reading on, try to fix the filter so that only the approved row is excluded.

### Approving by path and account

You fix it by pinning the full path and the account. Writing to `C:\Program Files` needs administrator rights and running as `NT AUTHORITY\SYSTEM` needs elevation, so the attacker has to win both before the exclusion helps them. Standard users can write to `C:\ProgramData` by default, which is why the second row in the hunt stays an alert.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="2"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\Users\\Public\\updater.exe", "User": "CONTOSO\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\Windows\\SysWOW64\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\"C:\\Windows\\SysWOW64\\rundll32.exe\"", "ParentImage": "C:\\Program Files\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\Windows\\explorer.exe", "User": "CONTOSO\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\Windows\\System32\\rundll32.exe", "ParentImage": "C:\\ProgramData\\Contoso\\Updater\\updater.exe", "User": "NT AUTHORITY\\SYSTEM"}
]
```
```yaml filter focus="2-4,11-13"
title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
# review-by: 2027-06-18, or at the next golden image release
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage: 'C:\Program Files\Contoso\Updater\updater.exe'
    User: 'NT AUTHORITY\SYSTEM'
  condition: not selection
```

All four events now behave as expected. Compare the tabs before you ship it. Kusto splits the account into `AccountName` and `AccountDomain`, and ES|QL lowers both sides of each comparison with `to_lower`, so a value that matches in one SIEM can miss in another. If your EDR agent records the parent's code signer, add it as a third field, as matching a signer takes a stolen certificate.

### Choosing the key

Whether a filter holds depends on its key. You score the key the way [Scoring rules](#scoring-rules) scores a field, by how hard the value is for the attacker to produce.

| Key | Stable across the fleet | Attacker can produce it |
| --- | --- | --- |
| `CommandLine` | No: GUIDs, temp paths, versions | Yes, they write it |
| Process name | Yes | Yes, rename the file |
| Path under `AppData`, `ProgramData`, `Temp`, `Users\Public` | Mostly | Yes, standard user |
| Path under `Program Files` or `Windows` | Yes | Needs administrator |
| `OriginalFileName` | Yes, survives renaming | Needs an edited or different binary |
| Account (`SYSTEM`, a service account) | Yes | Needs elevation or the credential |
| Code signer | Yes | Needs a stolen certificate |

Combine one stable key with one the attacker can't produce. You should avoid unstable keys such as a command line with a GUID in it, as they tempt the next engineer to widen the entry with `contains` or a wildcard, and the widened entry becomes the gap.

### Exclusions attackers can match

Shared rules carry exclusions that fit someone else's fleet. The [SigmaHQ rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) for this behaviour excludes any parent whose path contains `\AppData\Local\`, which also excludes every dropper a standard user can write. Each pattern below fails for the same reason, as the attacker controls the value.

| Exclusion | Why it fails | Use instead |
| --- | --- | --- |
| `ParentImage\|contains: '\AppData\Local\'` | Any user can write there | Full path, plus account or signer |
| `CommandLine\|contains: '--update'` | The attacker adds the string | Parent and account |
| `ParentImage\|endswith: '\updater.exe'` | Any file can have that name | Full path in an admin-only folder |

### Keeping the baseline current

A stack count approves whatever is already running. If an intruder has been on two hosts for a month, their parent process is in the hunt. Triage each row below a threshold you choose, such as 1% of the fleet, before it enters the filter, however benign its name sounds.

Run the hunt over at least 35 days. Patch Tuesday, month-end finance jobs and monthly agent updates show up once in a 30-day window, and a 7-day hunt misses them. Splunk's [PEAK baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting) write-up also suggests baselining groups of similar systems separately. A parent that's normal on 40 build servers is worth an alert on a finance laptop, so add the host group to the filter entry next to the path.

A new golden image, an upgraded agent in a versioned folder or a new EDR changes the paths, and the old entries then exclude nothing while the new ones alert. Rerun the hunt when the image changes or the review date passes, and diff the result against the filter in a pull request. For signals a list of approved values cannot express, such as command tempo, score sessions statistically and alert on the score, as [anomaly scoring](/docs/operating-model/scoring#scoring-anomalies-in-python) does.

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
- [SigmaHQ: Rundll32 Execution Without CommandLine Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml)
- [SigmaHQ: Rundll32 Execution Without Parameters](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_without_parameters.yml)
- [Splunk: Suspicious Rundll32 no Command Line Arguments](https://github.com/splunk/security_content/blob/develop/detections/endpoint/suspicious_rundll32_no_command_line_arguments.yml)
- [Splunk: Rundll32 with no Command Line Arguments with Network](https://github.com/splunk/security_content/blob/develop/detections/endpoint/rundll32_with_no_command_line_arguments_with_network.yml)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
- [ATT&CK T1218.011: Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- [Splunk: Baseline Hunting with the PEAK Framework](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting)
- [Splunk: Introducing the PEAK Threat Hunting Framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework)
