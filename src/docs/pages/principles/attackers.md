---
icon: hunt
title: Real attacker behaviour
description: Build the rule list from incident write-ups and threat reports, and score each technique they describe before writing a rule.
---

A report gives the binary, the flags in the operator's order, the host and the account. Those four facts decide whether a rule fires. The ATT&CK ID only tags the rule.

<Flow :steps="[
  { label: 'Threat report', sub: 'advisory or incident review' },
  { label: 'Technique', sub: 'command line, host, account', via: 'extract' },
  { label: 'R, O, D score', sub: 'intake table', via: 'score', accent: true },
  { label: 'Outcome', via: 'route', branches: [
    { label: 'New rule', sub: 'in shadow first' },
    { label: 'Check rule', sub: 'filters and test events' },
    { label: 'Log gap ticket', sub: 'source not in the SIEM' },
    { label: 'IOC lookup', sub: 'expires in 30 days' },
  ] },
]" />

## One report, scored

CISA advisories AA24-038A and AA23-144A describe Volt Typhoon on domain controllers in US critical infrastructure. The scores below are for a utility with Windows domain controllers behind a Fortinet VPN, and relevance (R), observability (O) and durability (D) are the 0 to 2 scores from the [intake table](/docs/operating-model#cti-intake).

| Report detail | R | O | D | Outcome |
| --- | --- | --- | --- | --- |
| Exit traffic through KV botnet SOHO routers | 2 | 2 | 0 | Indicator of compromise (IOC) lookup with a 30-day expiry, plus a 90-day retro hunt |
| FortiGuard appliance as the way in | 2 | 0 | 2 | Log gap ticket, as the appliance logs aren't in the SIEM |
| `ntdsutil "ac i ntds" i "c full ..."` on a domain controller | 2 | 2 | 2 | Check the [NTDS.dit rule](/docs/deeper/ntds) and its filters |
| `netsh interface portproxy add` on a PRTG server | 2 | 2 | 2 | Check the [RDP tunnelling](/docs/deeper/rdp-tunnelling) rule |
| `Get-EventLog security -instanceid 4624` | 2 | 2 | 2 | New rule in shadow, unless the pack carries SigmaHQ's EventLog recon rule |
| Selected event logs cleared | 2 | 2 | 2 | Check the [log tampering](/docs/deeper/log-tampering) rules |

A rule that matches `activate instance` misses the short notation `ac i ntds`. A filter for the AD backup job can also exclude the advisory's `ntdsutil` path. The [Volt Typhoon lab](/docs/advanced/volt-typhoon) turns these details into quiet rules and a correlation that pages on the combination.

## Report techniques as a checklist

This script reads technique IDs on standard input and marks each one with the rules in `rules/` that carry its `attack.` tag. Unticked techniques go to intake, and ticked ones without a test event go to [Test and measure rules](/docs/principles/testing).

```bash [checklist.sh]
#!/usr/bin/env bash
# Reads ATT&CK technique IDs on stdin, prints a Markdown checklist against a rules folder
rules=${1:-rules}
sort -u | while read -r t; do
  hits=$(grep -rliE "^\s*-\s*attack\.${t,,}\s*$" "$rules" | paste -sd, -)
  if [ -n "$hits" ]; then echo "- [x] $t $hits"; else echo "- [ ] $t"; fi
done
```

Feed it from a PDF advisory, or from the ATT&CK group page's technique list in MITRE's STIX data (G1017 is Volt Typhoon, 81 techniques in the current release).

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

Internal incident reviews go through the same script and table. A finding the SIEM didn't alert on scores relevance 2. On a managed platform the outcome is often a question to the vendor, as [Team setups](/docs/operating-model#platform-setups) describes.

## Rules with no report

A rule with no `references:` key is usually a matrix fill-in that its author can't tie to an intrusion. This lists them from the repository root.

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

- [CISA: PRC state-sponsored actors compromise and maintain persistent access to U.S. critical infrastructure (AA24-038A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a)
- [CISA: PRC state-sponsored cyber actor living off the land to evade detection (AA23-144A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)
- [Microsoft: Volt Typhoon targets US critical infrastructure with living-off-the-land techniques](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [MITRE ATT&CK: OS Credential Dumping, NTDS (T1003.003)](https://attack.mitre.org/techniques/T1003/003/)
- [MITRE CTI: ATT&CK in STIX 2.1](https://github.com/mitre/cti)
- [Sigma specification: rule references](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
