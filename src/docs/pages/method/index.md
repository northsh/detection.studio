---
icon: target
title: Pyramid of Pain
description: How indicator, tool and behaviour rules differ in lifetime, shown on one LSASS dumping attack.
badges: ["IOCs", "behaviour", "T1003.001"]
---

Every rule picks something to look for, and that choice decides how long the rule stays useful. A hash rule is exact and dies when the attacker recompiles. A behaviour rule survives new tools for years, but it also fires on administrators and security products until you tune it.

This page detects LSASS credential dumping three ways and hardens the best one. [Scoring rules](/docs/method/robustness) turns the same idea into a number you can write into each rule.

> [!TIP] Do this
> 1. Build core coverage from behaviour rules. Add tool rules for the common tools.
> 2. Keep IOCs in a lookup with an expiry date, out of the rule repository.

## The six levels

David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) orders indicators by what it costs the attacker to change them. The table maps each level to fields in your logs.

| Level | Pain for the attacker | Fields in your logs | How the attacker gets past it |
| --- | --- | --- | --- |
| Hash values | Trivial | `Hashes`, `sha256` | Recompile or change one byte |
| IP addresses | Easy | `DestinationIp`, `src_ip` | Move to another server or VPN exit |
| Domain names | Simple | `QueryName`, `DestinationHostname` | Register another domain |
| Network and host artifacts | Annoying | User agents, pipe names, registry paths, URL patterns | Change the tool's configuration |
| Tools | Challenging | `OriginalFileName`, tool arguments, `Imphash` | Write or buy a different tool |
| Tactics, techniques and procedures | Tough | Access rights, process lineage, API-level events | Give up the technique |

The bottom three levels are what most people call IOCs. They are exact and describe one attacker at one moment. They pay off in response and retro-hunts, and they go stale when treated as durable detections. Step through the attacker's moves below and watch which levels stop detecting the attack.

<PyramidExplorer />

## One attack, three rules

The attack is credential dumping from LSASS, [T1003.001](https://attack.mitre.org/techniques/T1003/001/). The attacker starts with an off-the-shelf Mimikatz binary. When that is caught, they rebuild it under another file name, then run it interactively so that the command line shows only a path. Each rule below sees the same sequence and fails in a different place.

## Matching the indicator

An incident report lists the SHA256 of the Mimikatz build. [Sysmon](/docs/sources) writes all hashes into one `Hashes` field, so the rule uses `contains`. The hash values are invented.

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
  {"_expect": true, "_note": "An attacker runs a recompiled Mimikatz with new hashes under a renamed file", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit", "Hashes": "MD5=9A1F4C7E2B8D3A6F0E5C1B9D7A2E4F68,SHA256=D41E8B7A2C9F05E6B3A1D8C4F7E2093B5A6C1D8E4F7B2A9C0E3D6F1B8A5C4E27"},
  {"_expect": false, "_note": "A user checks their own privileges with whoami", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv", "Hashes": "MD5=7B2E4D6F8A0C1E3B5D7F9A1C3E5B7D90,SHA256=1C4E7A0D3F6B9E2C5A8D1F4B7E0A3C6F9B2E5D8A1C4F7B0E3D6A9C2F5B8E1D47"}
]
```

The rule catches the renamed copy, because renaming does not change the contents, and misses the rebuild. Adding the new hash only restarts a race the attacker wins. The [Microsoft Defender](/docs/defender) tab shows the converter turning the match into a lookup on Defender's own `SHA256` column.

### Where IOCs belong

A Sigma rule has no expiry date, confidence score or source, so a repository of IOC rules becomes thousands of stale lines. Feed IOCs into a lookup table that your SIEM joins against, set an expiry on every entry, and retro-hunt the last 30 to 90 days when a batch arrives. SigmaHQ makes the same split: campaign and malware rules go in [`rules-emerging-threats`](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats). If you must write an IOC rule, give it a review date, because an IP reassigned to a CDN shows up as a false positive months later.

## Matching the tool

The next rule detects Mimikatz itself. Its `module::command` arguments are a strong sign of the tool, and the rule also checks the binary name. In the third event the operator types commands at the Mimikatz prompt, so the process starts with no arguments.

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
  {"_expect": true, "_note": "An attacker runs Mimikatz from the Downloads folder to dump logon passwords", "Image": "C:\\Users\\jsmith\\Downloads\\mimikatz.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit"},
  {"_expect": true, "_note": "An attacker runs a recompiled Mimikatz with new hashes under a renamed file", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit"},
  {"_expect": true, "_note": "An attacker starts renamed Mimikatz with no arguments to type commands interactively", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "C:\\Users\\Public\\wuauhelper.exe"},
  {"_expect": false, "_note": "A user checks their own privileges with whoami", "Image": "C:\\Windows\\System32\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv"}
]
```

The rule catches the rebuild through its arguments and misses the interactive run. Before reading on, try to fix the rule in the editor. Look at the third event for a field that still names the tool.

### The fix

`Image` is a path the attacker chooses. `OriginalFileName` comes from the version resource compiled into the executable, so a rename does not change it. Matching either field catches the interactive run.

```diff [rules/mimikatz-execution.yml]
   selection_img:
-    Image|endswith: '\mimikatz.exe'
+    - Image|endswith: '\mimikatz.exe'
+    - OriginalFileName: 'mimikatz.exe'
```

The attacker still has two cheap ways past it. They can edit the version resource before compiling, or switch tools. ProcDump, the `comsvcs.dll` MiniDump export and Task Manager all dump LSASS, and each needs a tool rule of its own.

> [!FIELD] Microsoft Threat Intelligence, 2022
> Between March and August 2022, Microsoft saw tracked actors dump LSASS with the `comsvcs.dll` MiniDump export, ProcDump's `-ma` switch, Task Manager and modified Mimikatz builds, as its [LSASS credential dumping post](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) describes. Only one of those four would trip a Mimikatz tool rule.

Keep tool rules as high-precision alerts. When one fires, the analyst knows what ran. Do not count them as coverage of the technique.

## Matching the behaviour

Every LSASS dumper must open `lsass.exe` with the right to read its memory. Sysmon logs that request as [event ID 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess), Sigma's `process_access` category, with the granted rights in `GrantedAccess`. The rule below lists the masks Mimikatz requests, taken from MITRE's [CAR analytic](https://car.mitre.org/analytics/CAR-2019-04-004), and excludes an EDR agent that reads LSASS as part of its job.

The rule does not care about the tool's name, hash or arguments, so the renamed Mimikatz matches. Two dumpers that ask for different rights do not. Before reading on, try to make the rule catch every access that can read LSASS memory without listing more masks. The memory-read right is `PROCESS_VM_READ`, which is `0x0010`.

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

## Matching the bit

`GrantedAccess` is a hex bit mask. `0x1010` is `0x1000` (`PROCESS_QUERY_LIMITED_INFORMATION`) plus `0x0010` (`PROCESS_VM_READ`). The read bit is set whenever the second-to-last hex digit is odd, and Sigma has no bitwise operator, so a regular expression tests that digit.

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

All six events behave as expected. The rule now asks whether the process could read LSASS memory, whatever numbers one tool prefers. In the [ES|QL](/docs/elastic) tab the backend rewrote the case-insensitive flag into explicit character classes. If your SIEM has no regular expressions, SigmaHQ's [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) rule lists `GrantedAccess|endswith` values such as `10`, `30` and `50` instead.

## Precision and robustness

The bit rule is harder to evade and much noisier. CTID's field testing found that most benign LSASS access uses full access (`0x1fffff`), while `0x1010` and `0x1410` are rare. A rule that includes full access fires on every EDR sensor, backup agent and installer that opens LSASS.

Run both rules. Keep the exact-mask rule as a `high` alert. Run the bit rule as `medium` or as a hunt, review its results by `SourceImage` for a few weeks, and move each confirmed product into a [filter file](/docs/pipelines/filters). Once the filters settle, the bit rule takes over as the alert.

> [!FIELD] Red Canary, 2023
> Red Canary's [LSASS Memory analysis](https://redcanary.com/threat-detection-report/techniques/lsass-memory/) recommends learning which tools access LSASS for legitimate reasons in your environment first, then alerting on deviations. It names cross-process events, which event ID 10 provides, as some of the best telemetry for this technique.

Pin each exclusion to something the attacker cannot write. A filter on a full program path can be matched by an administrator who drops a file there, while a filter on the account that runs the process is harder to borrow.

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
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
