---
icon: target
title: Pyramid of Pain
description: How indicator, tool and behaviour rules differ in cost and lifetime.
badges: ["IOCs", "tools", "behaviour", "T1003.001"]
---

Every detection rule picks something to look for, and that choice decides how long the rule stays useful. A rule on a file hash is exact and almost never wrong, but it stops working the moment the attacker rebuilds the file. A rule on what the attack has to do to the operating system keeps working across tools and years, but it also fires on administrators and security products that do similar things. Most of the work in detection engineering is deciding where on that scale each rule should sit.

David Bianco described this scale in 2013 as the [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html). His point was that indicators differ in how much it hurts the attacker when you detect them, and that defenders should spend more effort near the top.

This page maps the levels to Windows logs and Sigma fields, then detects one attack three ways: by indicator, by tool and by behaviour. Each rule comes with test events in which the attacker changes something, so you can watch each approach hold or break.

## The six levels

The pyramid orders indicators from the cheapest for an attacker to change at the bottom to the most expensive at the top. Bianco labelled each level with the pain it causes the attacker when it is detected and blocked. The table maps each level to fields you will find in Windows and network logs.

| Level | Pain for the attacker | Fields in your logs | How the attacker gets past it |
| --- | --- | --- | --- |
| Hash values | Trivial | `Hashes`, `sha256` | Recompile or change one byte |
| IP addresses | Easy | `DestinationIp`, `src_ip` | Move to another server or VPN exit |
| Domain names | Simple | `QueryName`, `DestinationHostname` | Register another domain |
| Network and host artifacts | Annoying | User agents, pipe names, registry paths, URL patterns | Change the tool's configuration |
| Tools | Challenging | `OriginalFileName`, tool arguments, `Imphash` | Write or buy a different tool |
| Tactics, techniques and procedures | Tough | Access rights, process lineage, API-level events | Give up the technique |

The bottom three levels are what most people mean by indicators of compromise (IOCs). They come from incident reports and threat intelligence feeds, they are exact, and they describe one attacker at one moment. The top level describes what any attacker must do to reach a goal, whoever they are and whatever they run. The middle levels sit between the two and are where most good Sigma rules end up.

The pyramid does not say that the bottom levels are useless. Bianco's own summary is that the point of detecting indicators is to respond to them, and that some indicators are far more valuable than others. An IOC that arrives the day of an intrusion and catches the second stage of it is worth a great deal. The trouble starts when an IOC is treated as a durable detection and left in place for years.

The pyramid is easiest to see as a sequence of moves. Each time a rule catches them, the attacker changes the cheapest thing that rule depends on. Step through the moves below and watch which levels stop detecting the attack, and what each change costs the attacker.

<PyramidExplorer />

## One attack, three rules

The attack for the rest of this page is credential dumping from LSASS, ATT&CK technique [T1003.001](https://attack.mitre.org/techniques/T1003/001/). The Local Security Authority Subsystem Service (`lsass.exe`) holds credential material for logged-on users, and an attacker with administrator rights on a workstation reads its memory to collect passwords and hashes for the next step. Mimikatz is the best-known tool for this, but ProcDump, the `comsvcs.dll` MiniDump export, Task Manager and many custom tools can all do it.

The attacker in the test events starts with an off-the-shelf Mimikatz binary. When that is caught, they rebuild it from source with a different file name, then run it interactively so that the command line shows nothing useful. Each of the three rules below sees the same sequence and fails in a different place.

## Matching the indicator

An incident report lists the SHA256 hash of the Mimikatz build that was used, and the quickest response is a rule that looks for it. [Sysmon](/docs/sources) writes all configured hashes into one `Hashes` field, so the rule uses `contains`. The hash values on this page are invented for the example.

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
  {"_expect": true, "_note": "original build", "Image": "C:\\Users\\jsmith\\Downloads\\mimikatz.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": true, "_note": "renamed copy", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": true, "_note": "rebuilt", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=9A1F4C7E2B8D3A6F0E5C1B9D7A2E4F68,SHA256=D41E8B7A2C9F05E6B3A1D8C4F7E2093B5A6C1D8E4F7B2A9C0E3D6F1B8A5C4E27"},
  {"_expect": false, "_note": "admin tool", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv", "Hashes": "MD5=7B2E4D6F8A0C1E3B5D7F9A1C3E5B7D90,SHA256=1C4E7A0D3F6B9E2C5A8D1F4B7E0A3C6F9B2E5D8A1C4F7B0E3D6A9C2F5B8E1D47"}
]
```

The rule catches the original binary and the renamed copy, because renaming a file does not change its contents. It misses the rebuilt binary, and the attacker needed only to change one string and recompile. There is nothing to fix in this rule. Adding the new hash only restarts the race, and the attacker can produce hashes faster than anyone can write them down.

Look at the [Microsoft Defender](/docs/defender) tab. The converter turned `Hashes|contains: 'SHA256=...'` into a match on Defender's own `SHA256` column, which shows how naturally a hash fits a column lookup rather than a text search.

IP addresses and domain names behave the same way one level up. A rule with `DestinationIp` set to `203.0.113.7` stops working when the attacker moves to `198.51.100.24`, which costs them a few minutes with a cloud provider. Domains last a little longer because registering one leaves a trail, but not long enough to justify a hand-written rule.

### Where IOCs belong

IOCs are worth collecting, and they are worth matching against all of your logs. They are not worth maintaining as individual Sigma rules. A Sigma rule has no expiry date, no confidence score and no record of which report the value came from, and a repository full of them turns into thousands of stale lines that nobody dares delete.

Feed IOCs into a threat intelligence platform or a lookup table that your SIEM joins against, and set an expiry on every entry. Whenever a new batch arrives, run a retro-hunt over the last 30 to 90 days. That is often where IOCs pay off most, because an attacker who has since moved on may have used the old infrastructure in your network before anyone knew to look.

SigmaHQ follows a similar split. Its main `rules` folder holds generic detections for behaviours and implementations, while rules for specific campaigns, malware and zero-days go into a separate [`rules-emerging-threats`](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats) folder because they are only relevant for a period of time.

> [!WARNING] IOC rules never expire on their own
> If you do write an IOC rule in Sigma, put it in an equivalent folder of your own and give it a review date. Otherwise it keeps matching a value that may since have been reassigned to a cloud customer or a CDN, and the first sign is a false positive months later.

## Matching the tool

The next step up is to detect Mimikatz itself, whatever its hash. Mimikatz commands use a `module::command` syntax, so arguments such as `sekurlsa::logonpasswords` are a strong sign of the tool, and the rule also checks for the binary by name. The events are the same attack sequence as before, with the rebuilt binary now run interactively, which means the operator types the commands at the Mimikatz prompt and the process starts with no arguments.

```sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="7-14"
title: Mimikatz execution
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: '\mimikatz.exe'
  selection_cli:
    CommandLine|contains:
      - 'sekurlsa::'
      - 'lsadump::'
      - 'privilege::debug'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "original build", "Image": "C:\\Users\\jsmith\\Downloads\\mimikatz.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit"},
  {"_expect": true, "_note": "rebuilt", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit"},
  {"_expect": true, "_note": "interactive", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "C:\\Users\\Public\\wuauhelper.exe"},
  {"_expect": false, "_note": "admin tool", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv"}
]
```

The rule now catches the rebuilt binary, because the attacker still passed Mimikatz commands on the command line. It misses the interactive run: the file is not called `mimikatz.exe` and the command line contains only its path. Before reading on, try to fix the rule in the editor above. Look at the fields of the third event for one that still names the tool.

### The fix

The `Image` field holds the path on disk, which the attacker chooses. The `OriginalFileName` field comes from the version information compiled into the executable, and Sysmon reads it from the file itself, so renaming the file does not change it. Matching on either field catches the interactive run without adding noise.

```diff [rules/mimikatz-execution.yml]
   selection_img:
-    Image|endswith: '\mimikatz.exe'
+    - Image|endswith: '\mimikatz.exe'
+    - OriginalFileName: 'mimikatz.exe'
```

The list under `selection_img` is an `or` between the two fields. With that change all four events behave as expected.

The rule is still a tool rule, though, and the attacker has two cheap ways past it. They can edit the version resource before compiling, which removes `mimikatz.exe` from `OriginalFileName`, and they can stop using Mimikatz. ProcDump with `-ma lsass.exe`, `rundll32.exe` calling the MiniDump export of `comsvcs.dll`, and Task Manager's "Create dump file" all produce an LSASS dump, and each would need a tool rule of its own. SigmaHQ maintains separate rules for most of them, which is a fair measure of how much upkeep this level takes.

> [!FIELD] Microsoft Threat Intelligence, 2022
> Between March and August 2022, Microsoft saw tracked actors dump LSASS with the `comsvcs.dll` MiniDump export, ProcDump's `-ma` switch, Task Manager and modified Mimikatz builds, as its [LSASS credential dumping post](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) describes. Only one of those four would trip a Mimikatz tool rule.

Tool rules are still worth having. When one fires, the analyst knows exactly what ran and can respond at once, and false positives are rare because few legitimate programs pass `sekurlsa::` on a command line. Treat them as high-precision alerts that cover the common case, not as your coverage of the technique.

## Matching the behaviour

Every LSASS dumping tool has to do the same thing at some point: open a handle to `lsass.exe` with the right to read its memory. On Windows that request goes through `OpenProcess`, and Sysmon logs it as [event ID 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess) (process access), which Sigma calls the `process_access` category. The `GrantedAccess` field records the access rights that were granted as a hex bit mask. The right that matters most here is `PROCESS_VM_READ` (`0x0010`), usually combined with one of the query rights, `PROCESS_QUERY_INFORMATION` (`0x0400`) or `PROCESS_QUERY_LIMITED_INFORMATION` (`0x1000`).

The rule below looks for access to LSASS with the masks that MITRE's [CAR analytic](https://car.mitre.org/analytics/CAR-2019-04-004) and the [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/analytics/lsass_memory/) project list for Mimikatz-style memory reads, `0x1010` and `0x1410`, plus two masks that CAR adds. It also excludes an EDR agent that inspects LSASS with the same rights as part of its job. The source process names in the events are invented.

```sigma live targets="splunk,esql@ecs_windows" focus="7-15"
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
falsepositives:
  - Security and backup products that inspect LSASS
level: high
```
```json events
[
  {"_expect": true, "_note": "original build", "SourceImage": "C:\\Users\\jsmith\\Downloads\\mimikatz.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "rebuilt", "SourceImage": "C:\\Users\\Public\\wuauhelper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "custom dumper", "SourceImage": "C:\\ProgramData\\svc\\health.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1410"},
  {"_expect": false, "_note": "EDR agent", "SourceImage": "C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1410"},
  {"_expect": false, "_note": "query only", "SourceImage": "C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1000"}
]
```

The rule does not care what the tool is called, what its hash is or how it was started. The original build, the rebuilt and [renamed binary](/docs/deeper/renamed) and an unknown dumper all match, because each of them asked Windows for the same rights on the same process. The attacker can only get past it by reading LSASS memory some other way, such as a driver or a different access pattern, and each of those costs far more than a recompile.

The inventory agent in the last event asks only for `0x1000`, which lets it query basic information but not read memory, so the rule leaves it alone.

> [!FIELD] Microsoft Threat Intelligence, 2023
> Microsoft's [Volt Typhoon report](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) describes an actor that worked through valid accounts and built-in binaries, including an attempt to dump credentials from LSASS. Microsoft's conclusion was that activity using normal sign-in channels and system binaries needs behavioural monitoring, because there is no attacker tool to match.

### Tuning the behaviour rule

That durability comes with work. Many legitimate products open LSASS, including EDR sensors, backup agents and some monitoring tools, and you only learn which ones by running the rule in your environment and reading what it finds.

> [!FIELD] Red Canary, 2023
> Red Canary's [LSASS Memory analysis](https://redcanary.com/threat-detection-report/techniques/lsass-memory/) recommends first learning which tools access LSASS for legitimate reasons in your environment, then alerting on deviations. It also names cross-process events as some of the best telemetry for this technique, which is exactly what event ID 10 provides.

The `filter_main_edr` selection pins the agent by its full path. An attacker who already has administrator rights could place a binary at that path, so keep a filter like this as narrow as possible. If you can move it into a [Sigma filter file](/docs/pipelines/filters), it will be easier to review across rules.

> [!WARNING] Check that Sysmon logs LSASS access
> Sysmon records event ID 10 only when its configuration includes rules for it, and most configurations limit it to a few target processes. Check that `lsass.exe` is one of them before you trust the silence of this rule.

The mask list has a weakness of its own. Dumping tools that ask for full access (`0x1fffff`) are not covered, and full access is also the most common mask in benign access to LSASS, so adding it here would flood the rule. The [robustness page](/docs/method/robustness) works through that trade-off.

## Comparing the three

The table summarises how the three rules compare on the attack above. The ratings are relative to each other, not absolute, and they assume an attacker who notices they are being caught and adapts.

| | Indicator rule | Tool rule | Behaviour rule |
| --- | --- | --- | --- |
| Cost to write | Minutes, from a report | An hour, from the tool's documentation | Days, from research and testing |
| False positives | Almost none | Few | Many until tuned |
| Useful lifetime | Days to weeks | Months to years, until the tool changes | Years, until the technique changes |
| Attacker's cost to evade | Recompile or move server | Rename, edit, or switch tool | Find a different technique |
| Upkeep | Constant, and needs expiry | Moderate, one rule per tool | Tuning filters as products change |
| Best home | Threat intelligence lookups and retro-hunts | High-precision alert rules | Core detection rules and hunting queries |

## Layering them

A detection program needs all three, used for different jobs. Build the core of your coverage from behaviour rules, because they are the only kind that keep working while you are busy with something else. Add tool rules for the common tools in each technique, because they give analysts a fast, unambiguous alert and catch the many attackers who never bother to customise anything. Keep IOCs out of the rule repository and in a lookup with an expiry date, and use them for fast response and for searching back through your logs.

The layers also back each other up. When a behaviour rule fires on something new, the tool and hash it found become an IOC and possibly a new tool rule. When an IOC match turns up a binary nobody had seen, its behaviour points to the technique rule that should have caught it, and a miss there is a gap worth fixing. Writing every rule with [test events](/docs/testing) that include the attacker's next move, as the blocks on this page do, shows you which layer a rule belongs to.

<Cards>
<Card title="Robustness" icon="shield" href="/docs/method/robustness">Score rules by what the attacker can change, and document them.</Card>
<Card title="Filters" icon="filter" href="/docs/pipelines/filters">Keep exclusions for agents like the EDR sensor in one file.</Card>
<Card title="Testing rules" icon="test" href="/docs/testing">Prove a rule catches the attack and ignores normal activity.</Card>
</Cards>

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [MITRE CAR-2019-04-004: Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- [ATT&CK T1003.001: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks (2022)](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [Microsoft: Volt Typhoon targets US critical infrastructure with living-off-the-land techniques (2023)](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [Red Canary Threat Detection Report: LSASS Memory](https://redcanary.com/threat-detection-report/techniques/lsass-memory/)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [Sysmon event ID 10: ProcessAccess](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess)
- [SigmaHQ rule types](https://github.com/SigmaHQ/sigma#-rule-types)
- [SigmaHQ: Potential Credential Dumping Activity Via LSASS](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_memdump.yml)
