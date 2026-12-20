---
icon: target
title: Write against behaviour
description: Match what the attacker has to do on the host, so a renamed tool or an obfuscated command still fires the rule, and baseline it until it is quiet enough to page.
badges: ["IOCs", "behaviour", "baselines", "T1003.001"]
---

A hash rule breaks on a recompile and a tool-name rule on a rename. The sections below follow LSASS credential dumping ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)) up David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html), then baselines a behaviour rule until it is quiet enough to page.

## The pyramid

<PyramidExplorer />

Each level up costs the attacker more to change. Hashes, IP addresses and domains go stale within weeks, faster against an [agent-driven intrusion](/docs/deeper/machine-speed) that rebuilds its tools.

## Matching the hash

This rule takes an invented SHA256 from an incident report. [Sysmon](/docs/sources) puts every hash in one `Hashes` field, so the rule uses `contains`.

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

The rebuild gets a new hash and misses. The [Defender](/docs/defender) tab turns `Hashes|contains` into `SHA256 startswith`, as Defender keeps each hash in its own column.

### Keeping IOCs out of rules

This lookup holds indicators of compromise (IOCs), each with an expiry date, and the search below matches Sysmon hashes against it.

```csv [lookups/ioc_sha256.csv]
sha256,source,expires
6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702,IR-2026-114,2027-01-31
```

```spl
index=sysmon EventCode=1
| rex field=Hashes "SHA256=(?<sha256>[0-9A-F]{64})"
| lookup ioc_sha256.csv sha256 OUTPUT source expires
| where isnotnull(source) AND strptime(expires, "%Y-%m-%d") > now()
```

A feed update edits the CSV with no rule change. Loki and plain Elasticsearch have no lookup tables, so file IOC rules with a review date beside campaign rules, as SigmaHQ's [`rules-emerging-threats`](https://github.com/SigmaHQ/sigma/tree/master/rules-emerging-threats) does.

## Matching the tool

```sigma live targets="splunk,esql@ecs_windows" focus="6-9"
title: Mimikatz by original file name or arguments
logsource:
  product: windows
  category: process_creation
detection:
  selection_pe:
    OriginalFileName: 'mimikatz.exe'
  selection_cli:
    CommandLine|contains: 'sekurlsa::'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "A recompiled Mimikatz renamed to wuauhelper.exe keeps its original file name", "Image": "C:\\Users\\Public\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit"},
  {"_expect": false, "_note": "ProcDump writes a full LSASS dump, and the Mimikatz rule misses it", "Image": "C:\\Users\\Public\\procdump64.exe", "OriginalFileName": "procdump", "CommandLine": "procdump64.exe -accepteula -ma lsass.exe C:\\Windows\\Temp\\l.dmp"},
  {"_expect": false, "_note": "rundll32 dumps LSASS through comsvcs.dll MiniDump, and the Mimikatz rule misses it", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\l.dmp full"},
  {"_expect": false, "_note": "Task Manager creates a dump file of LSASS, and the Mimikatz rule misses it", "Image": "C:\\Windows\\System32\\Taskmgr.exe", "OriginalFileName": "Taskmgr.exe", "CommandLine": "\"C:\\Windows\\system32\\taskmgr.exe\" /4"}
]
```

[Microsoft](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) saw actors use the methods in all four events in 2022, and the tool rule catches the first. It makes a precise alert that does not count as technique coverage.

## Matching the behaviour

Every dumper opens `lsass.exe` with the right to read its memory, which Sysmon logs as [event ID 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess) with the rights in `GrantedAccess`. This rule lists the Mimikatz masks from [CAR-2019-04-004](https://car.mitre.org/analytics/CAR-2019-04-004), and misses the second and third events. Before reading on, try to make the rule catch every access that can read LSASS memory without listing more masks.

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

Sysmon logs event ID 10 only for targets its configuration includes, so run `Sysmon64.exe -c` on a host to print the loaded configuration and look for this include.

```xml [sysmonconfig.xml]
<RuleGroup name="" groupRelation="or">
  <ProcessAccess onmatch="include">
    <TargetImage condition="end with">lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

## Testing the read bit

| `GrantedAccess` | [Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) | `PROCESS_VM_READ` (`0x0010`) |
| --- | --- | --- |
| `0x1010` | `QUERY_LIMITED_INFORMATION`, `VM_READ` | Set |
| `0x1418` | `QUERY_LIMITED_INFORMATION`, `QUERY_INFORMATION`, `VM_READ`, `VM_OPERATION` | Set |
| `0x1fffff` | `PROCESS_ALL_ACCESS` | Set |
| `0x101400` | `SYNCHRONIZE`, `QUERY_LIMITED_INFORMATION`, `QUERY_INFORMATION` | Clear |
| `0x14c0` | `QUERY_LIMITED_INFORMATION`, `QUERY_INFORMATION`, `CREATE_PROCESS`, `DUP_HANDLE` | Clear |

The read bit is set whenever the second-to-last hex digit is odd. Sigma has no bitwise operator, so a regex tests that digit.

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

In field tests by MITRE's Center for Threat-Informed Defense (CTID), most benign LSASS access used `0x1fffff`, so this rule runs as a hunt until its [baseline](#baselining-a-behaviour-rule) is quiet, and the exact-mask rule alerts. Without regex support, SigmaHQ's [suspicious LSASS access flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) rule lists `GrantedAccess|endswith` values such as `10`, `30` and `50`.

### Brokered LSASS handles

[NanoDump](https://github.com/fortra/nanodump) can make seclogon or `WerFault.exe` open LSASS for it. The seclogon route's `0x14c0` in the last table row misses the regex. SigmaHQ covers both routes, and this converts them from a clone of [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma).

```bash
sigma convert -t splunk -p splunk_windows \
  rules/windows/process_access/proc_access_win_lsass_seclogon_access.yml \
  rules/windows/process_access/proc_access_win_lsass_werfault.yml
```

```text
TargetImage="*\\lsass.exe" SourceImage="*\\svchost.exe" GrantedAccess="0x14c0" CallTrace="*seclogon.dll*"

SourceImage="*\\WerFault.exe" TargetImage="*\\lsass.exe" GrantedAccess="0x1FFFFF"
```

Both match on `svchost.exe` and `WerFault.exe`, so an LSASS filter that approves either by name hides them.

## Scoring rules

CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) scores each field by who controls its value.

| Level | Controlled by | Examples in Sigma fields |
| --- | --- | --- |
| 5 | Any use of the technique | Registry writes under `Schedule\TaskCache\Tree` |
| 4 | The technique, with few variations | `GrantedAccess` of `0x1010` or `0x1410` on `lsass.exe` |
| 3 | The operating system | Logon type, `OriginalFileName` of a built-in binary |
| 2 | The attacker's tool | Arguments, `OriginalFileName` of Mimikatz |
| 1 | The attacker, freely | `Hashes`, `Image`, IP addresses, domains, pipe names |

Along the `condition`, [`and` takes the lowest level and `or` the highest](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/). CAR's analytic adds a Mimikatz `CallTrace` (level 2) to its mask check (level 4), so it scores 2. This rule records its score and blind spots, as Palantir's [ADS framework](https://github.com/palantir/alerting-detection-strategy-framework) suggests, and `sigma check rules/` accepts the custom `robustness` key.

```yaml [rules/lsass-memory-read.yml]
description: |
  Detects a process opening lsass.exe with the PROCESS_VM_READ right.
  Blind spots: dumping through a kernel driver or a duplicated handle.
falsepositives:
  - Backup and antivirus products that scan LSASS
robustness: 4
```

## Baselining a behaviour rule

<Flow title="Baselining rundll32 without arguments" :steps="[
  { label: 'Hunt', sub: 'rule as a 35-day search' },
  { label: 'Stack count', sub: 'by parent and account', via: 'stats' },
  { label: 'Triage', sub: 'rows under 1% of hosts', via: 'review' },
  { label: 'Filter file', sub: 'approved rows', via: 'pull request', accent: true },
  { label: 'Alerts', sub: 'everything else', via: 'sigma convert' },
]" />

`rundll32.exe` started without arguments loads nothing, and SigmaHQ's [no-parameters rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_no_params.yml) ties it to Cobalt Strike beacons ([T1218.011](https://attack.mitre.org/techniques/T1218/011/)). Some software does it too. A stack count approves whatever already runs, intruders included.

### Stack-counting the fleet

This hand-written SPL covers 35 days so Patch Tuesday and month-end jobs appear, as Splunk's [PEAK baseline hunting](https://www.splunk.com/en_us/blog/security/peak-baseline-hunting) suggests. The [Sentinel](/docs/sentinel#filters-or-watchlists) and [Elastic](/docs/elastic/tuning#hunting-with-esql) pages run the same hunt.

```spl
index=sysmon EventCode=1 OriginalFileName=RUNDLL32.EXE earliest=-35d
  (CommandLine="*rundll32.exe" OR CommandLine="*rundll32.exe\"" OR CommandLine="*rundll32")
| stats count dc(host) AS hosts values(User) AS users BY ParentImage
| sort - hosts
```

On 4,000 hosts:

| ParentImage | Hosts | Users | Verdict |
| --- | --- | --- | --- |
| `C:\Program Files\Contoso\Updater\updater.exe` | 3,912 | `NT AUTHORITY\SYSTEM` | Approve |
| `C:\ProgramData\Contoso\Updater\updater.exe` | 2 | `NT AUTHORITY\SYSTEM` | Investigate |
| `C:\Users\Public\updater.exe` | 1 | `CONTOSO\alice` | Investigate |

### Approving by process name

This filter approves the updater by name. The rule also matches `OriginalFileName`, so a [renamed](/docs/deeper/renamed) rundll32 still fires.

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

Two of four events go wrong. Anyone can name a file `updater.exe`. Before reading on, try to fix the filter so only the approved row is excluded.

### Approving by path and account

`C:\Program Files` needs administrator rights and `SYSTEM` needs elevation, while any user can write to `C:\ProgramData`, so that row stays an alert.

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

In the Kusto tab the account splits into `AccountName` and `AccountDomain`, and where the endpoint detection and response (EDR) agent records the parent's code signer, that signer makes a third field. Rerun the hunt when the golden image changes and diff it against this file in a pull request.

### Choosing the key

| Key | Stable across the fleet | Attacker can produce it |
| --- | --- | --- |
| `CommandLine` | No, GUIDs, temp paths, versions | Yes, they write it |
| Process name | Yes | Yes, rename the file |
| Path under `AppData`, `ProgramData`, `Temp`, `Users\Public` | Mostly | Yes, standard user |
| Path under `Program Files` or `Windows` | Yes | Needs administrator |
| `OriginalFileName` | Yes, survives renaming | Needs an edited or different binary |
| Account (`SYSTEM`, a service account) | Yes | Needs elevation or the credential |
| Code signer | Yes | Needs a stolen certificate |

A filter key pairs one stable column with one the attacker can't produce. Unstable keys get widened with `contains`, and SigmaHQ's own rule shows the gap that leaves.

```yaml [proc_creation_win_rundll32_no_params.yml]
    filter:
        ParentImage|contains:
            - '\AppData\Local\'
            - '\Microsoft\Edge\'
```

Any user can write under `\AppData\Local\`, so a beacon started from there passes this filter.

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [Summiting the Pyramid: Combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [MITRE CAR-2019-04-004: Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks (2022)](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [Microsoft: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md)
