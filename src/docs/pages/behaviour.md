---
icon: target
title: Behavioural detection
description: Match what the attacker has to do on the host, so a recompiled or renamed tool still fires the rule, and pick the behaviours to cover from real intrusion reports.
---

When you first write a detection for a particular tool, its filename or hash is often the easiest thing to look for. Both are readily available in many endpoint logs, and you can usually put together a working rule fairly quickly.

The difficulty comes when someone uses a different build of the tool or changes its name. If you want the detection to survive those changes, you need to understand what the tool does on the machine and which parts of that activity you're able to observe.

Take a report of someone dumping credentials from LSASS memory ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)). David Bianco's [Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) gives you a way to compare the evidence for a particular build with the evidence of a process trying to read that memory.

There's a trade-off. As you move away from the details of a particular tool and start looking for an operation that several programs have in common, you're more likely to pick up legitimate software too. Once you've chosen a behaviour from a threat report, [Baselining](/docs/baselining) helps you decide which matches should reach an analyst.

## The pyramid

Start at the bottom with a hash from the report. As you move up, consider what someone would have to change about the tool or the way they use it to avoid leaving each kind of evidence.

<PyramidExplorer />

The cost of making those changes helps explain why different rules stay useful for different lengths of time. Hashes, IP addresses and domains can go stale within weeks, or sooner in an [agent-driven intrusion](/docs/deeper/machine-speed) that rebuilds its tools.

## Matching the hash

A hash rule catches one build of Mimikatz, whatever the file is called. The SHA256 here is invented, and the rule uses `contains` as [Sysmon](/docs/coverage/telemetry) puts every hash in one `Hashes` field.

```sigma live focus="7-8"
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

Recompiling changes the hash. That's enough for the new build to escape this rule even if it behaves in the same way as the file in the report. To see how the same test translates to another source, open the [Defender](/docs/defender) tab. Each hash has its own column there, so the query changes from `Hashes|contains` to `SHA256 startswith`.

### Keeping IOCs out of rules

Indicators of compromise (IOCs) go stale. Keep them in a lookup with an expiry date on each. The search below matches Sysmon hashes against it.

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

```sigma live focus="6-9"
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

Compare the match with the four dumping methods [Microsoft](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/) reported in 2022. You can be quite precise about one of them and still miss the other three. To reach beyond that one tool, look for an operation several methods have in common.

## Matching the behaviour

A process that reads LSASS memory directly needs access to `lsass.exe` with permission to read its memory. Where Sysmon records that access, [event ID 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-10-processaccess) gives you the requested rights in `GrantedAccess`.

The rule below lists the masks seen with Mimikatz in [CAR-2019-04-004](https://car.mitre.org/analytics/CAR-2019-04-004). It misses the second and third events even though the processes requested permission to read memory. Before reading on, try to recognise that permission in each event without listing more masks.

```sigma live exercise focus="8-12"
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

> [!SUCCESS]- Show the answer
> The fix tests the `PROCESS_VM_READ` bit with a regex, and [Field availability](/docs/field-availability#testing-bits-in-a-mask) walks through it, along with the brokered handles from NanoDump that the regex misses.

## Scoring rules

The Center for Threat-Informed Defense (CTID)'s [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) scores each field by who controls its value.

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

## Choosing behaviours from reports

An ATT&CK ID tells you which technique the report describes. To turn it into a test, look for details you'd expect to find in an event, such as the binary and the flags in the order the operator used them. The host and account matter too, especially if a filter could exclude either of them.

<Flow :steps="[
  { label: 'Threat report', kind: 'file', sub: 'advisory or incident review' },
  { label: 'Technique', kind: 'concept', sub: 'command line, host, account', via: 'extract' },
  { label: 'R, O, D score', kind: 'decision', sub: 'intake table', via: 'score', accent: true },
  { label: 'Outcome', kind: 'decision', via: 'route', branches: [
    { label: 'New rule', kind: 'file', sub: 'in shadow first', icon: 'rule' },
    { label: 'Check rule', kind: 'action', sub: 'filters and test events', icon: 'rule' },
    { label: 'Log gap ticket', kind: 'event', sub: 'source not in the SIEM' },
    { label: 'IOC lookup', kind: 'query', sub: 'expires in 30 days' },
  ] },
]" />

### Scoring a threat report

Four of the six details below lead to a rule, and the others to an IOC lookup and a log gap ticket. They come from CISA advisories AA24-038A and AA23-144A, on Volt Typhoon on domain controllers in US critical infrastructure. The scores are for a utility with Windows domain controllers behind a Fortinet VPN, and relevance (R), observability (O) and durability (D) are the 0 to 2 scores from the [intake table](/docs/detection-as-code#cti-intake).

| Report detail | R | O | D | Outcome |
| --- | --- | --- | --- | --- |
| Exit traffic through KV botnet SOHO routers | 2 | 2 | 0 | Indicator of compromise (IOC) lookup with a 30-day expiry, plus a 90-day retro hunt |
| FortiGuard appliance as the way in | 2 | 0 | 2 | Log gap ticket, as the appliance logs aren't in the SIEM |
| `ntdsutil "ac i ntds" i "c full ..."` on a domain controller | 2 | 2 | 2 | Check the [NTDS.dit rule](/docs/deeper/ntds) and its filters |
| `netsh interface portproxy add` on a PRTG server | 2 | 2 | 2 | Check the [RDP tunnelling](/docs/deeper/rdp-tunnelling) rule |
| `Get-EventLog security -instanceid 4624` | 2 | 2 | 2 | New rule in shadow, unless the pack carries SigmaHQ's EventLog recon rule |
| Selected event logs cleared | 2 | 2 | 2 | Check the [log tampering](/docs/deeper/log-tampering) rules |

A rule that matches `activate instance` misses the short notation `ac i ntds`. A filter for the AD backup job can also exclude the advisory's `ntdsutil` path.

<Cards>
<Card href="/docs/advanced/volt-typhoon">Quiet rules for these details, and a correlation that pages on the combination.</Card>
</Cards>

### Report techniques as a checklist

A script can mark each technique ID in a report with the rules in `rules/` that carry its `attack.` tag. Unticked techniques go to intake, and ticked ones without a test event go to [Testing detections](/docs/testing).

```bash [checklist.sh]
#!/usr/bin/env bash
# Reads ATT&CK technique IDs on stdin, prints a Markdown checklist against a rules folder
rules=${1:-rules}
sort -u | while read -r t; do
  hits=$(grep -rliE "^\s*-\s*attack\.${t,,}\s*$" "$rules" | paste -sd, -)
  if [ -n "$hits" ]; then echo "- [x] $t $hits"; else echo "- [ ] $t"; fi
done
```

Feed the checklist script from a PDF advisory, or from the ATT&CK group page's technique list in MITRE's STIX data (G1017 is Volt Typhoon, 81 techniques in the current release).

```bash
# From a report
pdftotext aa24-038a.pdf - | grep -oE 'T[0-9]{4}(\.[0-9]{3})?' | ./checklist.sh rules

# From an ATT&CK group
curl -sSfo attack.json https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
jq -r --arg g G1017 '
  (.objects | map(select(.type == "attack-pattern" and (.revoked | not)))
            | map({key: .id, value: .external_references[0].external_id}) | from_entries) as $t
  | (.objects[] | select(.type == "intrusion-set" and .external_references[0].external_id == $g) | .id) as $id
  | .objects[] | select(.type == "relationship" and .relationship_type == "uses" and .source_ref == $id)
  | $t[.target_ref] // empty' attack.json | ./checklist.sh rules
```

```text
- [ ] T1003.001
- [x] T1003.003 rules/ntds.yml
- [ ] T1005
- [ ] T1006
```

Internal incident reviews go through the same script and table. A finding the SIEM didn't alert on scores relevance 2. On a managed platform the outcome is often a question to the vendor, as [Detection architectures](/docs/platforms) describes.

### Rules with no report

If a rule has no `references:` key, it can be difficult to tell whether it came from an incident or was written to fill a gap in the matrix. Run this command from the repository root to find rules whose authors may be able to supply that context.

```bash
grep -rL '^references:' rules/
```

```yaml [rules/ntds.yml]
references:
    - https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a
tags:
    - attack.credential-access
    - attack.t1003.003
```

## References

- [David Bianco: The Pyramid of Pain (2013)](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
- [MITRE CTID: Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/)
- [Summiting the Pyramid: Combining observables](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/detection-ttv/combiningobservables/)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [MITRE CAR-2019-04-004: Credential Dumping via Mimikatz](https://car.mitre.org/analytics/CAR-2019-04-004)
- [Microsoft: Detecting and preventing LSASS credential dumping attacks (2022)](https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/)
- [CISA: PRC state-sponsored actors compromise and maintain persistent access to U.S. critical infrastructure (AA24-038A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a)
- [CISA: PRC state-sponsored cyber actor living off the land to evade detection (AA23-144A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)
- [Microsoft: Volt Typhoon targets US critical infrastructure with living-off-the-land techniques](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [MITRE ATT&CK: OS Credential Dumping, NTDS (T1003.003)](https://attack.mitre.org/techniques/T1003/003/)
- [MITRE CTI: ATT&CK in STIX 2.1](https://github.com/mitre/cti)
- [Sigma specification: rule references](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
