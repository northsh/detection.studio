# Real attacker behaviour

> Build the rule list from incident write-ups and threat reports, and score each technique they describe before writing a rule.

Source: https://detection.studio/docs/principles/attackers

Build your rule list from what intruders did in incidents that someone wrote up, and use the ATT&CK matrix to tag the result. The matrix names a technique such as T1003.003, NTDS. A report tells you the binary, the flags in the order the operator typed them, the host it ran on and the account that ran it, and those four facts decide whether a rule fires or stays quiet.

> [!TIP] Do this
> 1. Take techniques from incident write-ups, government advisories and your own post-incident reviews, then tag the rules with ATT&CK IDs.
> 2. Score every technique in a report with the [CTI intake](https://detection.studio/docs/operating-model#cti-intake) table before anyone opens a pull request.
> 3. Copy the command line from the report into a test event, so the rule is tested against the attacker's spelling.
> 4. Put the report's URL in the rule's `references:` list.

## One report, scored

CISA advisory AA24-038A and its 2023 companion AA23-144A describe Volt Typhoon on domain controllers in US critical infrastructure. The table scores what the advisories and Microsoft's write-up describe, for a utility that runs Windows domain controllers behind a Fortinet VPN. Relevance (R), observability (O) and durability (D) are the 0 to 2 scores from the [intake table](https://detection.studio/docs/operating-model#cti-intake).

| Report detail | R | O | D | Outcome |
| --- | --- | --- | --- | --- |
| Exit traffic through KV botnet SOHO routers | 2 | 2 | 0 | Indicator of compromise (IOC) lookup with a 30-day expiry, plus a 90-day retro hunt |
| FortiGuard appliance as the way in | 2 | 0 | 2 | Log gap ticket, as the appliance logs aren't in the SIEM |
| `ntdsutil "ac i ntds" i "c full ..."` on a domain controller | 2 | 2 | 2 | Check the [NTDS.dit rule](https://detection.studio/docs/deeper/ntds) and its filters first |
| `netsh interface portproxy add` on a PRTG server | 2 | 2 | 2 | Check the [RDP tunnelling](https://detection.studio/docs/deeper/rdp-tunnelling) rule first |
| `Get-EventLog security -instanceid 4624` | 2 | 2 | 2 | A new rule in shadow, unless your pack already carries SigmaHQ's EventLog recon rule |
| Selected event logs cleared | 2 | 2 | 2 | Check the [log tampering](https://detection.studio/docs/deeper/log-tampering) rules first |

Two advisories produce one new rule, three checks of existing rules, a log gap and a short-lived lookup. A filter written last year for the AD backup job can exclude the exact `ntdsutil` path the advisory shows, so check existing rules as carefully as you write the new one.

The matrix alone would have sent you to T1003.003 and stopped there. The advisory adds the short notation `ac i ntds`, which a rule matching `activate instance` misses, and the detail that the operator reached the domain controller over RDP with a domain administrator account. The [Volt Typhoon lab](https://detection.studio/docs/advanced/volt-typhoon) turns those details into quiet rules and a correlation that pages on the combination.

Your own incident reviews describe your estate, which makes them the most relevant reports you have. Score them with the same table, and give every "the SIEM didn't alert" finding relevance 2.

## Checking the rule list

Run two checks each quarter. The first lists rules that cite no report at all, which are usually matrix fill-ins that their authors can't tie to an intrusion.

```bash
grep -rL '^references:' rules/
```

The second works the other way round. Take the last five incident reports relevant to your sector, list the techniques they describe, and mark each one as covered by a tested rule, covered by a rule with no test, or missing. The missing ones go to intake, and the untested ones go to [Test and measure rules](https://detection.studio/docs/principles/testing).
On a managed platform the outcome is often a question to the vendor first, as [Team setups](https://detection.studio/docs/setup) describes.

## References

- [CISA: PRC state-sponsored actors compromise and maintain persistent access to U.S. critical infrastructure (AA24-038A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a)
- [CISA: PRC state-sponsored cyber actor living off the land to evade detection (AA23-144A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a)
- [Microsoft: Volt Typhoon targets US critical infrastructure with living-off-the-land techniques](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/)
- [MITRE ATT&CK: OS Credential Dumping, NTDS (T1003.003)](https://attack.mitre.org/techniques/T1003/003/)
- [Sigma specification: rule references](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
