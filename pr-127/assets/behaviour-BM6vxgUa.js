var e=`---
icon: target
title: Write against behaviour
description: Match what the attacker has to do on the host, so a renamed tool or an obfuscated command still fires the rule, and baseline it until it is quiet enough to page.
badges: ["IOCs", "behaviour", "baselines", "T1003.001"]
---

A hash rule breaks on a recompile and a tool-name rule on a rename. A rule on what the attacker has to do, such as opening LSASS with read access, survives new tools for years, but fires on admins and security products until you baseline it.

> [!TIP] Do this
> 1. Build core coverage from behaviour rules, plus tool rules for common tools.
> 2. Keep indicators of compromise (IOCs) in a lookup with an expiry date, outside the rule repository.
> 3. [Baseline](#baselining-a-behaviour-rule) each behaviour rule in a filter file before it alerts.

## The pyramid

David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) orders indicators by what it costs the attacker to change them.

| Level | Fields in your logs | Change that breaks the rule |
| --- | --- | --- |
| Hash values | \`Hashes\`, \`sha256\` | One changed byte |
| IP addresses | \`DestinationIp\`, \`src_ip\` | A new server or VPN exit |
| Domain names | \`QueryName\`, \`DestinationHostname\` | A newly registered domain |
| Network and host artifacts | User agents, pipe names, registry paths | A config change in the tool |
| Tools | \`OriginalFileName\`, tool arguments, \`Imphash\` | A different tool |
| Tactics, techniques and procedures (TTPs) | Access rights, process lineage | Dropping the technique |

The bottom three are IOCs, which go stale within weeks, faster against an [agent-driven intrusion](/docs/deeper/machine-speed) that rebuilds its tools.

## Matching the hash

The next sections follow LSASS credential dumping ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)) from stock Mimikatz to a renamed rebuild. This rule takes an invented SHA256 from an incident report, with \`contains\` because [Sysmon](/docs/sources) puts every hash in one \`Hashes\` field.

\`\`\`sigma live targets="splunk,esql,kusto@microsoft_xdr" focus="7-8"
title: Known Mimikatz build by hash
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Hashes|contains: 'SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702'
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker runs Mimikatz from the Downloads folder to dump logon passwords", "Image": "C:\\\\Users\\\\jsmith\\\\Downloads\\\\mimikatz.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "mimikatz.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": true, "_note": "An attacker renames the same Mimikatz build to wuauhelper.exe in Public", "Image": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": false, "_note": "An attacker runs a recompiled Mimikatz with new hashes under a renamed file", "Image": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit", "Hashes": "MD5=9A1F4C7E2B8D3A6F0E5C1B9D7A2E4F68,SHA256=D41E8B7A2C9F05E6B3A1D8C4F7E2093B5A6C1D8E4F7B2A9C0E3D6F1B8A5C4E27"},
  {"_expect": false, "_note": "A user checks their own privileges with whoami", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv", "Hashes": "MD5=7B2E4D6F8A0C1E3B5D7F9A1C3E5B7D90,SHA256=1C4E7A0D3F6B9E2C5A8D1F4B7E0A3C6F9B2E5D8A1C4F7B0E3D6A9C2F5B8E1D47"}
]
\`\`\`

The renamed copy matches and the rebuild misses. Adding its hash restarts a race the attacker wins with one recompile. The [Defender](/docs/defender) tab shows the converter turning \`Hashes|contains\` into \`SHA256 startswith\`, as Defender keeps each hash in its own column.

### Keeping IOCs out of rules

Keep IOCs in a list with an expiry on each entry, such as a Splunk lookup or an Elastic Security indicator match rule, so feed updates skip the repository. Loki and plain Elasticsearch have no lookup tables. There, file IOC rules with a review date beside campaign rules, as SigmaHQ's [\`rules-emerging-threats\`](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats) does.

## Matching the tool

A tool rule matches Mimikatz arguments such as \`sekurlsa::\`, or its \`OriginalFileName\`, which survives a rename. It catches the rebuild and misses every other dumper. In 2022 [Microsoft](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) saw actors use \`comsvcs.dll\` MiniDump, ProcDump \`-ma\`, Task Manager and modified Mimikatz, and a Mimikatz rule catches one of the four. Keep tool rules as high-precision alerts, but don't count them as technique coverage.

## Matching the behaviour

Every dumper opens \`lsass.exe\` with the right to read its memory, which Sysmon logs as [event ID 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess) with the rights in \`GrantedAccess\`. This rule lists the Mimikatz masks from [CAR-2019-04-004](https://car.mitre.org/analytics/CAR-2019-04-004), and two dumpers slip past it. Before reading on, try to make the rule catch every access that can read LSASS memory without listing more masks. The memory-read right is \`PROCESS_VM_READ\`, \`0x0010\`.

\`\`\`sigma live exercise targets="splunk,esql@ecs_windows" focus="8-12"
title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\\\ProgramData\\\\svc\\\\health.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\\\Users\\\\Public\\\\dbg.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\backup-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x101400"}
]
\`\`\`

> [!WARNING] Check that Sysmon logs LSASS access
> Sysmon records event ID 10 only for targets its configuration names, so check \`lsass.exe\` is one.

## Testing the read bit

\`0x1010\` is \`0x1000\` plus the read bit \`0x0010\`, which is set whenever the second-to-last hex digit is odd. Sigma has no bitwise operator, so a regex tests that digit.

\`\`\`sigma live targets="splunk,esql@ecs_windows" focus="8"
title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|re|i: '^0x[0-9a-f]*[13579bdf][0-9a-f]$'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\\\ProgramData\\\\svc\\\\health.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\\\Users\\\\Public\\\\dbg.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\backup-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x101400"}
]
\`\`\`

All six events now behave as expected. Without regex support, use SigmaHQ's [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) rule, which lists \`GrantedAccess|endswith\` values such as \`10\`, \`30\` and \`50\`.

## Splitting the alerts

In field tests by MITRE's Center for Threat-Informed Defense (CTID), most benign LSASS access used \`0x1fffff\`, while \`0x1010\` and \`0x1410\` were rare. Alert on the exact-mask rule and run the bit rule as a hunt until its [baseline](#baselining-a-behaviour-rule) is quiet.

### Brokered LSASS handles

[NanoDump](https://github.com/fortra/nanodump) can make seclogon or \`WerFault.exe\` open LSASS for it, so \`SourceImage\` shows \`svchost.exe\` or \`WerFault.exe\`, and the seclogon route's \`0x14c0\` misses the regex. Run SigmaHQ's [MalSecLogon](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_seclogon_access.yml) and [WerFault](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_werfault.yml) rules beside it, and keep those two out of any LSASS filter keyed on name alone.

## Scoring rules

CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) scores each field by who controls its value.

| Level | Controlled by | Examples in Sigma fields |
| --- | --- | --- |
| 5 | Any use of the technique | Registry writes under \`Schedule\\TaskCache\\Tree\` |
| 4 | The technique, with few variations | \`GrantedAccess\` of \`0x1010\` or \`0x1410\` on \`lsass.exe\` |
| 3 | The operating system | Logon type, \`OriginalFileName\` of a built-in binary |
| 2 | The attacker's tool | Arguments, \`OriginalFileName\` of Mimikatz |
| 1 | The attacker, freely | \`Hashes\`, \`Image\`, IP addresses, domains, pipe names |

[Combine the scores](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/) along the \`condition\`, where \`and\` takes the lowest level and \`or\` the highest. CAR's analytic adds a Mimikatz \`CallTrace\` (level 2) to its mask check (level 4), so it scores 2. Rescore after each tuning change, and record the score and blind spots in the rule, as Palantir's [ADS framework](https://github.com/palantir/alerting-detection-strategy-framework) suggests. Check your CI validators accept a custom field such as \`robustness\` first.

\`\`\`yaml [rules/lsass-memory-read.yml]
description: |
  Detects a process opening lsass.exe with the PROCESS_VM_READ right.
  Blind spots: dumping through a kernel driver or a duplicated handle.
falsepositives:
  - Backup and antivirus products that scan LSASS
robustness: 4
\`\`\`

## Baselining a behaviour rule

Stack-count a rare behaviour by keys the attacker can't write, approve the normal rows in a [filter file](/docs/pipelines/filters) and alert on the rest.

### Stack-counting the fleet

\`rundll32.exe\` started without arguments loads nothing, and SigmaHQ's [no-parameters rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) ties it to Cobalt Strike beacons ([T1218.011](https://attack.mitre.org/techniques/T1218/011/)). Some software does it too, so hunt first. This hand-written SPL stacks by parent, and the [Sentinel](/docs/sentinel#filters-or-watchlists) and [Elastic](/docs/elastic/tuning#hunting-with-esql) pages run the same hunt.

\`\`\`spl
index=sysmon EventCode=1 OriginalFileName=RUNDLL32.EXE
  (CommandLine="*rundll32.exe" OR CommandLine="*rundll32.exe\\"" OR CommandLine="*rundll32")
| stats count dc(host) AS hosts values(User) AS users BY ParentImage
| sort - hosts
\`\`\`

On 4,000 hosts:

| ParentImage | Hosts | Users | Verdict |
| --- | --- | --- | --- |
| \`C:\\Program Files\\Contoso\\Updater\\updater.exe\` | 3,912 | \`NT AUTHORITY\\SYSTEM\` | Approve |
| \`C:\\ProgramData\\Contoso\\Updater\\updater.exe\` | 2 | \`NT AUTHORITY\\SYSTEM\` | Investigate |
| \`C:\\Users\\Public\\updater.exe\` | 1 | \`CONTOSO\\alice\` | Investigate |

### Approving by process name

The first filter approves the updater by name. The rule also matches \`OriginalFileName\`, so a [renamed](/docs/deeper/renamed) rundll32 still fires.

\`\`\`sigma live exercise targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="10-14"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\updater.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\\"C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\ProgramData\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"}
]
\`\`\`
\`\`\`yaml filter focus="9-11"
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
    ParentImage|endswith: '\\updater.exe'
  condition: not selection
\`\`\`

Only two of four events behave as expected, because anyone can name a file \`updater.exe\`. Before reading on, try to fix the filter so only the approved row is excluded.

### Approving by path and account

Pin the full path and the account. \`C:\\Program Files\` needs administrator rights and \`SYSTEM\` needs elevation, while any user can write to \`C:\\ProgramData\`, so that row stays an alert.

\`\`\`sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="2"
title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\updater.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\\"C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\ProgramData\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"}
]
\`\`\`
\`\`\`yaml filter focus="2-4,11-13"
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
    ParentImage: 'C:\\Program Files\\Contoso\\Updater\\updater.exe'
    User: 'NT AUTHORITY\\SYSTEM'
  condition: not selection
\`\`\`

All four events now behave as expected. In the Kusto tab the account splits into \`AccountName\` and \`AccountDomain\`. If your endpoint detection and response (EDR) agent records the parent's code signer, add it as a third field.

### Choosing the key

Score a filter key the way [Scoring rules](#scoring-rules) scores a field.

| Key | Stable across the fleet | Attacker can produce it |
| --- | --- | --- |
| \`CommandLine\` | No, GUIDs, temp paths, versions | Yes, they write it |
| Process name | Yes | Yes, rename the file |
| Path under \`AppData\`, \`ProgramData\`, \`Temp\`, \`Users\\Public\` | Mostly | Yes, standard user |
| Path under \`Program Files\` or \`Windows\` | Yes | Needs administrator |
| \`OriginalFileName\` | Yes, survives renaming | Needs an edited or different binary |
| Account (\`SYSTEM\`, a service account) | Yes | Needs elevation or the credential |
| Code signer | Yes | Needs a stolen certificate |

Combine one stable key with one the attacker can't produce. An unstable key gets widened with \`contains\`, and the widened entry becomes the gap. Check shared rules too. The SigmaHQ rule above excludes any parent containing \`\\AppData\\Local\\\`, which any user can write to.

### Keeping the baseline current

A stack count approves whatever already runs, intruders included, so triage every row under 1% of the fleet before it enters the filter. Hunt over at least 35 days so Patch Tuesday and month-end jobs appear, and baseline build servers and finance laptops separately, as Splunk's [PEAK baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting) suggests. Rerun the hunt when the golden image changes and diff it against the filter in a pull request. For signals a list can't express, such as command tempo, use [anomaly scoring](/docs/operating-model/scoring#scoring-anomalies-in-python).

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [Summiting the Pyramid: Combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [MITRE CAR-2019-04-004: Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks (2022)](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
`;export{e as default};
//# sourceMappingURL=behaviour-BM6vxgUa.js.map