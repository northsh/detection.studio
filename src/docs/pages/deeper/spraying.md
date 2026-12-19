---
icon: hunt
title: Password spraying
description: Count failed logons per source with Sigma correlation rules.
badges: ["value_count", "group-by", "timespan", "cidr"]
attack: ["T1110.003"]
---

A password spray tries one or two common passwords against many accounts, instead of many passwords against one account. Each account sees only one or two failures, which stays under any lockout threshold, and with a large enough list of accounts the attacker usually finds one person who chose `Spring2026!`. ATT&CK tracks this as [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/), next to classic guessing as [T1110.001](https://attack.mitre.org/techniques/T1110/001/).

No single event in a spray is suspicious. A failed logon is the most ordinary event in a Windows log, so a rule that matches one has nothing to say. What gives a spray away is the pattern across many events, one source failing against many different accounts in a short time. Sigma expresses that with a [correlation rule](https://sigmahq.io/docs/meta/correlations.html), which counts the matches of a simpler base rule. This page builds the base rule first, because a correlation is only as good as the events it counts, then adds the count, an exclusion and a follow-up rule for a successful logon.

## A spray in the logs

When a network logon fails, the Windows host that refused it writes event 4625 to its Security log. The fields that matter for spraying are listed below. On domain controllers, failed Kerberos pre-authentication shows up as event 4771 and failed NTLM validation as event 4776, so a complete programme covers those too. This page uses 4625 because it has the clearest fields.

| Field | Meaning | Spray value |
| --- | --- | --- |
| `TargetUserName` | The account that failed to log on | Many different values |
| `IpAddress` | The source of the attempt | One value, or a few |
| `LogonType` | `3` for network, `10` for remote interactive, `2` for console | Usually `3` |
| `SubStatus` | Why it failed | `0xC000006A` (wrong password) or `0xC0000064` (no such account) |

The ratio of the two `SubStatus` values is useful during triage. Mostly `0xC0000064` means the attacker is guessing account names as well as passwords. Mostly `0xC000006A` means they already have a valid list of accounts, which tells you something about what they have already collected.

> [!WARNING] Cloud sprays do not reach event 4625
> The sprays in the field notes below targeted Microsoft cloud accounts, and their failures appear in the Entra ID sign-in logs, not in any Windows Security log. The same correlation works there with a different base rule, so write one for each identity provider that faces the internet.

## The base rule

The first rule describes a single failed logon. It is tempting to match event 4625 and nothing else, and let the correlation do the work. The test events show why that is a mistake. Two of them are real spray attempts from a remote address. The other three are local failures: a user mistyping their password at the console, a service starting with an expired password, and a local tool that authenticates over the loopback address.

```sigma live targets="splunk,esql,esql@ecs_windows" focus="7-9"
title: Failed logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
level: informational
```
```json events
[
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "bob", "IpAddress": "203.0.113.5", "SubStatus": "0xc0000064"},
  {"_expect": false, "_note": "Carol mistypes her password at the console of her own machine", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A service fails to start as svc_backup with a bad password", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A local process fails a network logon as dave over IPv6 loopback", "EventID": 4625, "LogonType": 3, "TargetUserName": "dave", "IpAddress": "::1", "SubStatus": "0xc000006a"}
]
```

The rule matches all five events, so the three local failures count as attempts, and that does more damage than it looks. Every console typo on every workstation shares the source `127.0.0.1`, and every service failure shares `-`. A correlation that counts distinct accounts per source sees one "source" with failures for hundreds of different users, and raises a spray alert every morning when people come back from the weekend.

Before reading on, try to fix the base rule so that only failures with a remote source match. Exclude the `-` placeholder, and use the `cidr` modifier for the IPv4 and IPv6 loopback ranges.

> [!WARNING] IPv6 ranges in Splunk
> [Splunk](/docs/splunk)'s `search` command matches IPv4 ranges written as `IpAddress="127.0.0.0/8"`, but community reports say it does not do the same for IPv6 ranges. If your Splunk data contains IPv6 sources, check that `::1` is excluded, and add the literal value next to the range if it is not. The [network egress](/docs/deeper/egress) page compares `cidr` across backends.

## Counting distinct accounts

With the local failures excluded, the base rule matches only attempts that came over the network, and it can feed a correlation. The rule below is a single file with two YAML documents separated by `---`. The first is the fixed base rule, which now has a `name`. The second is the correlation, which refers to the base rule by that name.

The correlation type is `value_count`: it counts distinct values of a field, here `TargetUserName`, within each group. `group-by: IpAddress` makes one group per source address, and `timespan: 30m` limits each count to half an hour. The rule fires when one source has failed against 10 or more different accounts in that window. That is a different question from `event_count`, which counts failures regardless of account and suits classic guessing against one account, as in [Guessing one account](#guessing-one-account).

This environment also runs a vulnerability scanner at `192.0.2.10`, which logs on to hosts with its own account and fails on the ones where it is not permitted. Its failures all use the `svc_vulnscan` account, so they cannot make up a spray on their own, but they add noise and you want them out. The filter excludes the scanner only when both the address and the account match. If someone takes over the scanner and sprays from it, the failures name other accounts and still count.

```sigma live targets="splunk,esql,esql@ecs_windows" focus="8-15,18-29"
title: Failed network logon
id: 3d9b1f62-7a4c-4e58-b0d3-5c6e7f8a9b10
name: failed_network_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  filter_main_local:
    - IpAddress: '-'
    - IpAddress|cidr:
        - '127.0.0.0/8'
        - '::1/128'
  condition: selection and not filter_main_local
level: informational
---
title: Password spray from one source
name: password_spray_from_one_source
correlation:
  type: value_count
  rules:
    - failed_network_logon
  group-by:
    - IpAddress
  timespan: 30m
  condition:
    field: TargetUserName
    gte: 10
level: high
```
```json events
[
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "bob", "IpAddress": "203.0.113.5", "SubStatus": "0xc0000064"},
  {"_expect": false, "_note": "Carol mistypes her password at the console of her own machine", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A service fails to start as svc_backup with a bad password", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A local process fails a network logon as dave over IPv6 loopback", "EventID": 4625, "LogonType": 3, "TargetUserName": "dave", "IpAddress": "::1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "The vulnerability scanner fails to log on with its own service account", "EventID": 4625, "LogonType": 3, "TargetUserName": "svc_vulnscan", "IpAddress": "192.0.2.10", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The scanner host fails a network logon as erin, an ordinary user", "EventID": 4625, "LogonType": 3, "TargetUserName": "erin", "IpAddress": "192.0.2.10", "SubStatus": "0xc000006a"}
]
```
```yaml filter focus="8-10"
title: Vulnerability scanner logon failures
logsource:
  product: windows
  service: security
filter:
  rules:
    - 3d9b1f62-7a4c-4e58-b0d3-5c6e7f8a9b10 # Failed network logon
  selection:
    IpAddress|cidr: '192.0.2.10/32'
    TargetUserName: 'svc_vulnscan'
  condition: not selection
```

The test events check which failures the base rule passes on to the count. The threshold itself is applied by the converted query, not by the test events, because counting needs a time series that seven sample events cannot provide. Read the Splunk output from the bottom up: `stats dc(TargetUserName)` counts distinct accounts, `by _time IpAddress` makes one group per source and time bucket, and `search value_count >= 10` keeps the groups over the threshold. The filter shows up as a `NOT` clause in the first line, before any counting happens.

> [!NOTE] Not every backend supports correlations
> Splunk and [ES|QL](/docs/elastic) convert this rule, and the [Microsoft Defender](/docs/defender) KQL backend refuses it with "Backend does not support correlation rules". On a backend without correlation support, convert the base rule and do the counting in that platform's own scheduled query or analytics rule, and keep the Sigma correlation as the documented intent.

## Guessing one account

Classic guessing has the opposite shape: many failures against one account. An `event_count` correlation on the same base rule counts matches per account, so a second document in the file covers it.

```yaml [brute-force.yml]
title: Many failed logons for one account
correlation:
  type: event_count
  rules:
    - failed_network_logon
  group-by:
    - TargetUserName
  timespan: 5m
  condition:
    gte: 10
level: medium
```

It fires when a single account reaches 10 failures within 5 minutes. You'll want to run it next to the spray rule, as a patient attacker stays under a per-account threshold.

> [!WARNING] Spell it group-by
> The key is `group-by`, with a hyphen. A rule that says `group_by` still loads without an error, but it counts every account together, so ten failures spread across ten different users raise the same alert as ten failures for one.

## Choosing group-by and timespan

The `group-by` field decides what "one attacker" means, and each choice misses something. Grouping by `IpAddress` catches a spray from one machine, but not a spray distributed across many addresses, which is common when attackers use cloud hosts or residential proxies. Grouping by the host that logged the event, or not grouping at all, catches distributed sprays but also mixes unrelated users together. A practical setup runs two correlations on the same base rule: one per source with a low threshold, and one across the whole domain with a higher one.

> [!FIELD] Microsoft, 2020
> Microsoft's analysis of [STRONTIUM credential harvesting](https://www.microsoft.com/en-us/security/blog/2020/09/10/strontium-detecting-new-patters-credential-harvesting/) described a spray tool that made about four attempts per hour per account for days or weeks. It rotated through a pool of about 1,100 IP addresses, mostly Tor, so nearly every attempt came from a new source. Grouping by `IpAddress` sees one failure per address and does not fire.

The `timespan` decides how slow an attacker can be. Many spraying tools wait between rounds so that each account's failure counter resets before the next attempt, and that wait is long enough to defeat a short window. A 30-minute window catches a fast spray, and a second rule with a window of several hours and a higher threshold catches a patient one. Longer windows cost more to run, so schedule them less often.

> [!FIELD] Microsoft, 2024
> In the [Storm-0940 report](https://www.microsoft.com/en-us/security/blog/2024/10/31/chinese-threat-actor-storm-0940-uses-credentials-from-password-spray-attacks-from-a-covert-network/), the CovertNetwork-1658 botnet made only one sign-in attempt per account per day in about 80 percent of cases, from a rotating set of compromised routers. Microsoft states plainly that watching for repeated failures from one IP address or against one account will not detect it. A window of a day or more, grouped by tenant rather than by source, is the shape that can.

There is one more effect to plan for. The Sigma specification allows backends to count in fixed time buckets, and both queries above do: Splunk uses `bin _time span=30m` and ES|QL uses `date_trunc`. A spray that starts at 10:25 and ends at 10:35 is split across two buckets, and each half may stay under the threshold. Set the threshold for roughly half the activity you want to catch, or use a window twice as long as the attack you expect.

The timeline below shows an hour of failed logons from three addresses. Start with the defaults, which match the converted queries, then switch to a sliding window, lengthen the timespan and lower the threshold to see which sources each choice catches.

<CorrelationExplorer />

## Spray followed by a success

A spray where every attempt fails is an attempted intrusion, and you can review it the next morning. A spray followed by a successful logon from the same source is a likely compromise, and it should page someone.

> [!FIELD] Microsoft, 2024
> The Midnight Blizzard intrusion that Microsoft disclosed in January 2024 began with a [password spray](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) that compromised a legacy, non-production test tenant account without multifactor authentication. The actor used a low number of attempts from residential proxies. One success on a forgotten account was enough, which is why the success deserves more attention than the failures.

Sigma's `temporal_ordered` correlation type expresses this sequence. The listed rules must match in order, within the timespan, for the same `group-by` values.

```yaml [rules/spray_then_success.yml]
title: Successful network logon
name: successful_network_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
  condition: selection
---
title: Password spray followed by a successful logon
correlation:
  type: temporal_ordered
  rules:
    - password_spray_from_one_source
    - successful_network_logon
  group-by:
    - IpAddress
  timespan: 1h
level: critical
```

The first entry in `rules` is the spray correlation from earlier on this page, referred to by its `name`, `password_spray_from_one_source`, because correlations can build on other correlations. Backend support for ordered correlations is patchier than for counts, so check yours before you plan around this rule. In this build, Splunk converts the whole chain into one search: a `multisearch` runs the spray count and the successful logon search side by side, and a final `where` clause checks that the spray came first. ES|QL refuses `temporal_ordered` as unsupported, and KQL refuses all correlations. Test the conversion for your backend before you depend on it.

## Keeping the count in Sigma

Spray detection belongs in Sigma even on a backend that has to run the count natively, because a Sigma correlation separates three decisions that a hand-written SIEM query tangles together. Which single events count lives in the base rule, the grouping and window live in the correlation, and the exclusions live in a filter. So a change to the scanner exclusion touches only the filter, a change to the window is one line in the correlation, and neither touches the base rule that other correlations may share. The base rule's test events stay meaningful too, because they check the part of the logic that individual events can prove.

A spray that finds a valid password often runs into MFA next, and the attacker's answer is to send pushes until the user approves one. [MFA fatigue](/docs/deeper/mfa-fatigue) counts those pushes with the same correlation approach.

## Hunting tips

Kerberos sprays skip event 4625. The [kerbrute README](https://github.com/ropnop/kerbrute) says its pre-authentication guesses don't trigger 4625 and generate 4771 on the domain controller instead, while still counting towards lockout. If your base rule reads only 4625, a kerbrute spray from a workstation inside your network is invisible to it. You should write a second base rule on 4771 with `Status` `0x18`, the wrong-password code, and feed it to the same `value_count` correlation on `TargetUserName`.

Entra ID's smart lockout [ignores repeats of the last three bad password hashes](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/authentication/howto-password-smart-lockout.md), so a phone retrying an old password fills the sign-in log without moving the lockout counter. Raw failure counts per account overstate those phones, which is one more reason to count distinct accounts. Entra returns error 50053 for a locked account and also for sign-ins it blocks on IP and behaviour signals, so a burst of `ResultType` 50053 across many accounts deserves its own rule.

Distributed sprays often share tooling even when they share no address. Peach Sandstorm sprayed thousands of organisations [from Tor addresses](https://www.microsoft.com/en-us/security/blog/2023/09/14/peach-sandstorm-password-spray-campaigns-enable-intelligence-collection-at-high-value-targets/) with a `go-http-client` user agent, almost only between 09:00 and 17:00 Iran Standard Time. You can add a third correlation grouped by the user agent, which catches what the per-address rule misses.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Brutforce enumeration with unexisting users (Kerberos)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-Kerberos%20%20brutforce%20enumeration%20with%20unexisting%20users.yaml) | mdecrevoisier/SIGMA-detection-rules | 4768 and 4771 with `Status` `0x6`, counted per domain controller with a `value_count` correlation (experimental) |
| [Password Spray Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_password_spray.yml) | SigmaHQ/sigma | Entra ID Protection's own `passwordSpray` risk detection |
| [Account Lockout](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_account_lockout.yml) | SigmaHQ/sigma | Entra sign-ins with `ResultType` 50053 |
| [Okta Security Threat Detected](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_security_threat_detected.yml) | SigmaHQ/sigma | Okta's `security.threat.detected` events, where ThreatInsight reports sprays |
| [Okta User Account Locked Out](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_user_account_locked_out.yml) | SigmaHQ/sigma | Okta lockouts after the maximum sign-in attempts |
| [Potential Password Spraying Attempt Using Dsacls.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_dsacls_password_spray.yml) | SigmaHQ/sigma | `dsacls` binding to LDAP with `/user:` and `/passwd:`, the spray seen from the attacker's host |
| [Potential Kerberos Pre-Authentication Failure for Machine Accounts](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/builtin/security/win_security_susp_failed_logon_for_service_account.yml) | SigmaHQ/sigma | 4771 failures for machine accounts, a hunting rule (experimental) |

## References

- [Sigma correlation rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
- [SigmaHQ: Correlations](https://sigmahq.io/docs/meta/correlations.html)
- [SigmaHQ: Failed Logon From Public IP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_susp_failed_logon_source.yml)
- [Microsoft: Event 4625, an account failed to log on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Splunk Security Content: Windows Multiple Invalid Users Failed To Authenticate Using NTLM](https://research.splunk.com/endpoint/57ad5a64-9df7-11eb-a290-acde48001122/)
- [Elastic: Multiple Logon Failure from the same Source Address](https://www.elastic.co/guide/en/security/current/multiple-logon-failure-from-the-same-source-address.html)
- [Microsoft: STRONTIUM, detecting new patterns in credential harvesting](https://www.microsoft.com/en-us/security/blog/2020/09/10/strontium-detecting-new-patters-credential-harvesting/)
- [Microsoft: Storm-0940 uses credentials from password spray attacks](https://www.microsoft.com/en-us/security/blog/2024/10/31/chinese-threat-actor-storm-0940-uses-credentials-from-password-spray-attacks-from-a-covert-network/)
- [Microsoft: Midnight Blizzard, guidance for responders](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)
- [ATT&CK T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft: Peach Sandstorm password spray campaigns enable intelligence collection](https://www.microsoft.com/en-us/security/blog/2023/09/14/peach-sandstorm-password-spray-campaigns-enable-intelligence-collection-at-high-value-targets/)
- [ropnop: kerbrute, Kerberos pre-authentication spraying](https://github.com/ropnop/kerbrute)
- [Microsoft: Entra smart lockout](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/authentication/howto-password-smart-lockout.md)
