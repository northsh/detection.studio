# Password spraying

> Count failed logons per source with Sigma correlation rules.

Source: https://detection.studio/docs/deeper/spraying

One failed logon might be a typo. If the same source fails against many accounts in a short time, you may be seeing a password spray ([T1110.003](https://attack.mitre.org/techniques/T1110/003/)). Trying one or two common passwords per account keeps the attempts below the lockout threshold.

Use a base rule to identify individual failures and a Sigma [correlation rule](https://sigmahq.io/docs/meta/correlations.html) to count how many accounts they involve.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) | A logon attempt on this computer fails, for any logon type and any reason | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Logon" for failure |
| [sshd logins](https://detection.studio/docs/sources/linux-macos#sshd-logins) | sshd accepts or rejects a login, meets an unknown user name, or loses the client before it logs in | `/var/log/auth.log` or `/var/log/secure`, [forwarded over syslog](https://detection.studio/docs/coverage/telemetry#syslog-and-appliances) |

## A spray in the Windows logs

In event 4625, a spray shows many `TargetUserName` values from one `IpAddress`. The event is written on the host that refused the logon. Kerberos and NTLM failures on domain controllers are 4771 and 4776, covered in [Hunting tips](#hunting-tips).

| Field | Meaning | Spray value |
| --- | --- | --- |
| `TargetUserName` | The account that failed to log on | Many different values |
| `IpAddress` | The source of the attempt | One value, or a few |
| `LogonType` | `3` for network, `10` for remote interactive, `2` for console | Usually `3` |
| `SubStatus` | Why it failed | `0xC000006A` (wrong password) or `0xC0000064` (no such account) |

If most of the failures carry `0xC0000064`, the attacker is guessing account names too. If most carry `0xC000006A`, they already have a list of valid accounts.

> [!WARNING] RDP failures often arrive as type 3
> Network Level Authentication checks the password before the RDP session exists, so a failed RDP logon appears as `LogonType: 3` rather than 10, as [Sophos X-Ops](https://www.sophos.com/en-us/blog/remote-desktop-protocol-queries-for-investigation) notes. A rule that counts only type 10 misses RDP sprays on most modern servers.

> [!WARNING] Cloud sprays do not reach event 4625
> Sprays against Microsoft cloud accounts, such as those in the field notes below, fail in the Entra ID sign-in logs. Write a base rule for each identity provider that faces the internet and feed it to the same correlation.

## The base rule

The base rule describes one failed logon, so event 4625 on its own looks like enough. The test events hold spray attempts from a remote address and local failures from a console typo, a service with an expired password and a local tool on the loopback address.

```sigma live exercise targets="splunk,esql,esql@ecs_windows" focus="7-9"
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
  {"_expect": true, "_note": "A remote address tries alice with a wrong password", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "bob", "IpAddress": "203.0.113.5", "SubStatus": "0xc0000064"},
  {"_expect": false, "_note": "Carol mistypes her password at the console of her own machine", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A service fails to start as svc_backup with a bad password", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A local process fails a network logon as dave over IPv6 loopback", "EventID": 4625, "LogonType": 3, "TargetUserName": "dave", "IpAddress": "::1", "SubStatus": "0xc000006a"}
]
```

Event 4625 alone matches all five events. Console typos and service failures would then count towards a spray. Every console typo on every workstation shares the source `127.0.0.1`, and every service failure shares `-`. A per-source count sees one "source" failing for hundreds of users and alerts every Monday morning.

Before reading on, try to fix the base rule so that only failures with a remote source match. Exclude the `-` placeholder, and use the `cidr` modifier for the IPv4 and IPv6 loopback ranges.

> [!WARNING] IPv6 ranges in Splunk
> Check in [Splunk](https://detection.studio/docs/splunk) that `::1` is excluded, and add the literal value if it isn't. The `search` command matches IPv4 ranges such as `IpAddress="127.0.0.0/8"`, and community reports say IPv6 ranges don't match. The [network egress](https://detection.studio/docs/deeper/egress) page compares `cidr` across backends.

## Counting distinct accounts

> [!SUCCESS]- Show the answer
> The `value_count` correlation counts distinct `TargetUserName` values per `IpAddress` in each 30-minute window and fires at 10. It refers to the fixed base rule by its new `name`.
>
> The vulnerability scanner at `192.0.2.10` fails logons as `svc_vulnscan` on hosts it can't reach. The filter excludes it only when both the address and the account match, so a spray from a hijacked scanner still counts.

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
  {"_expect": true, "_note": "A remote address tries alice with a wrong password", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5", "SubStatus": "0xc000006a"},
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
```json replay
[
  {"note": "One address tries ten accounts, one a minute", "alert": true, "every": "1m", "events": [
    {"_times": 10, "EventID": 4625, "LogonType": 3, "TargetUserName": "user{n}", "IpAddress": "203.0.113.5"}
  ]},
  {"note": "A phone with an old password fails as alice forty times", "alert": false, "every": "30s", "events": [
    {"_times": 40, "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "198.51.100.23"}
  ]},
  {"note": "One address tries an account every ten minutes for three hours", "alert": false, "every": "10m", "events": [
    {"_times": 18, "EventID": 4625, "LogonType": 3, "TargetUserName": "user{n}", "IpAddress": "203.0.113.5"}
  ]}
]
```

Splunk's `stats dc(TargetUserName) ... by _time IpAddress` counts distinct accounts per source and bucket. The filter is the second `NOT` clause on the first line, applied before counting.

> [!NOTE] Not every backend supports correlations
> Splunk and [ES|QL](https://detection.studio/docs/elastic) convert this rule. The [Microsoft Defender](https://detection.studio/docs/defender) KQL backend refuses it with "Backend does not support correlation rules", so convert the base rule there and count in the platform's own scheduled query.

## Guessing one account

An `event_count` correlation on the same base rule catches classic guessing ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)), many failures against one account.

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

Run the guessing rule next to the spray rule. It fires at 10 failures on one account within 5 minutes.

> [!WARNING] Spell it group-by
> A rule that says `group_by` still loads without an error, but it counts every account together. The key is `group-by`, with a hyphen. With the underscore, ten failures spread across ten different users raise the same alert as ten failures for one.

## Choosing group-by and timespan

`group-by` decides what counts as one attacker. `IpAddress` catches a spray from one machine and misses one spread across cloud hosts or residential proxies, while grouping by the logging host, or not at all, catches distributed sprays but mixes unrelated users. Run two correlations on the same base rule, one per source with a low threshold and one across the domain with a higher one.

<SprayShapeExplorer />

> [!FIELD] Microsoft, 2020
> Grouping by `IpAddress` does not fire on a spray tool like STRONTIUM's, because it sees one failure per address. Microsoft's analysis of [STRONTIUM credential harvesting](https://www.microsoft.com/en-us/security/blog/2020/09/10/strontium-detecting-new-patters-credential-harvesting/) described about four attempts per hour per account for days or weeks. The tool rotated through a pool of about 1,100 IP addresses, mostly Tor, so nearly every attempt came from a new source.

`timespan` decides how slow an attacker can be. Spraying tools wait between rounds so each account's failure counter resets. A 30-minute window catches a fast spray. For a patient one, add a second rule over several hours with a higher threshold, scheduled less often.

> [!FIELD] Microsoft, 2024
> Microsoft states plainly that watching for repeated failures from one IP address or against one account will not detect the CovertNetwork-1658 botnet. In the [Storm-0940 report](https://www.microsoft.com/en-us/security/blog/2024/10/31/chinese-threat-actor-storm-0940-uses-credentials-from-password-spray-attacks-from-a-covert-network/), it made only one sign-in attempt per account per day in about 80 percent of cases, from a rotating set of compromised routers. To catch it you need a window of a day or more, counted across the tenant instead of per source.

Watch what happens at 10:30. A spray running from 10:25 to 10:35 falls into two fixed buckets, and each half can stay below the threshold. Splunk uses `bin _time span=30m` for these buckets and ES|QL uses `date_trunc`. Try setting the threshold to about half the activity you want to catch or doubling the window.

Switch the timeline to a sliding window, lengthen the timespan or lower the threshold to see which sources each choice catches. It starts with an hour of failed logons from three addresses and the converted queries' settings.

<CorrelationExplorer />

## Spray followed by a success

A spray followed by a successful logon from the same source is a likely compromise and should page someone. One where every attempt fails can wait for the morning review.

> [!FIELD] Microsoft, 2024
> The Midnight Blizzard intrusion that Microsoft disclosed in January 2024 began with a [password spray](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) that compromised a legacy, non-production test tenant account without multifactor authentication. The actor made few attempts, from residential proxies.

Sigma's `temporal_ordered` correlation type matches a spray and then a successful logon from the same source. The listed rules must match in order, within the timespan, for the same `group-by` values.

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

Correlations can build on other correlations, so the first entry in `rules` is the spray correlation, referred to by its `name`. Splunk converts the chain into one `multisearch` with a final `where` that checks the spray came first. ES|QL refuses `temporal_ordered`, and KQL refuses all correlations.

## SSH sprays on Linux

An SSH spray has the same shape as a Windows one, one source and many accounts. Only the base rule changes. sshd writes a different line for each case:

| Line from sshd | Meaning |
| --- | --- |
| `Failed password for root from 203.0.113.9 port 40112 ssh2` | The account exists and the password was wrong |
| `Failed password for invalid user admin from 203.0.113.9 port 40114 ssh2` | The account doesn't exist, or `AllowUsers`, `DenyUsers` or its shell [shuts it out](https://detection.studio/docs/sources/linux-macos#sshd-logins) |
| `Invalid user admin from 203.0.113.9 port 40114` | The account doesn't exist. Key-only servers write this too |
| `PAM: Authentication failure for root from 203.0.113.9` | A wrong password at a keyboard-interactive prompt |
| `Connection closed by authenticating user root 203.0.113.9 port 40116 [preauth]` | The client left without logging in, often because the server takes keys only |

A rule on `Failed password` alone goes blind once you turn password logins off, though the spraying carries on. This base rule takes all five lines and needs `user` and `src_ip` extracted from the message, which Splunk's Linux add-on and Elastic's system integration do under their own field names.

```sigma live focus="8-14,17-28"
title: Failed SSH logon
id: 2f8c6a05-b7d3-4e19-a640-9c1e5d8b3f72
name: failed_ssh_logon
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|contains:
      - 'Failed password for '
      - 'PAM: Authentication failure for '
      - 'Invalid user '
      - ' authenticating user '
  condition: selection
level: informational
---
title: SSH password spray from one source
name: ssh_spray_from_one_source
correlation:
  type: value_count
  rules:
    - failed_ssh_logon
  group-by:
    - src_ip
  timespan: 30m
  condition:
    field: user
    gte: 5
level: high
```
```json events
[
  {"_expect": true, "_note": "The spray tries root", "message": "Failed password for root from 203.0.113.9 port 40112 ssh2", "user": "root", "src_ip": "203.0.113.9", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "A guess at a keyboard-interactive prompt", "message": "PAM: Authentication failure for backup from 203.0.113.9", "user": "backup", "src_ip": "203.0.113.9", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The spray tries an account that doesn't exist", "message": "Invalid user admin from 203.0.113.9 port 40114", "user": "admin", "src_ip": "203.0.113.9", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The spray reaches a key-only server", "message": "Connection closed by authenticating user root 203.0.113.9 port 40116 [preauth]", "user": "root", "src_ip": "203.0.113.9", "host": "db01.contoso.com"},
  {"_expect": false, "_note": "An engineer logs in with a key", "message": "Accepted publickey for jdoe from 192.0.2.44 port 51022 ssh2: ED25519 SHA256:example", "user": "jdoe", "src_ip": "192.0.2.44", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The vulnerability scanner checks SSH logins", "message": "Failed password for invalid user svc_vulnscan from 192.0.2.10 port 39914 ssh2", "user": "svc_vulnscan", "src_ip": "192.0.2.10", "host": "web01.contoso.com"}
]
```
```yaml filter focus="8-10"
title: Vulnerability scanner SSH failures
logsource:
  product: linux
  service: sshd
filter:
  rules:
    - 2f8c6a05-b7d3-4e19-a640-9c1e5d8b3f72 # Failed SSH logon
  selection:
    src_ip: '192.0.2.10'
    user: 'svc_vulnscan'
  condition: not selection
```
```json replay
[
  {"note": "One address tries five accounts in eight seconds", "alert": true, "every": "2s", "events": [
    {"_times": 5, "message": "Invalid user user{n} from 203.0.113.9 port 40114", "user": "user{n}", "src_ip": "203.0.113.9", "host": "web01.contoso.com"}
  ]},
  {"note": "One address tries root two hundred times", "alert": false, "every": "2s", "events": [
    {"_times": 200, "message": "Invalid user root from 203.0.113.9 port 40114", "user": "root", "src_ip": "203.0.113.9", "host": "web01.contoso.com"}
  ]}
]
```

Count SSH failures across the fleet. One server's own count stays under any sensible threshold. Since version 9.8, OpenSSH refuses a source once its failures add up, by default from about the third failed connection and for up to ten minutes, so one server logs a few accounts and then a `drop connection` line ending in `penalty: failed authentication`. Group by `src_ip` alone. That adds up the attempts from every server the attacker tried.

Take the account names from sshd's own log and leave auditd out of this one. Where sshd writes the audit record itself, it replaces every nonexistent account with `(invalid user)`, so fifty guessed names count as one.

## Keeping the count in Sigma

Keep the correlation in Sigma even where the backend counts natively. A scanner change then touches only the filter, and a window change is one line.

Once a spray finds a password, the attacker often meets MFA next.

- [MFA push fatigue](https://detection.studio/docs/deeper/mfa-fatigue): Count the pushes that follow, with the same kind of correlation.

## Hunting tips

Kerberos sprays skip event 4625. The [kerbrute README](https://github.com/ropnop/kerbrute) says its pre-authentication guesses don't trigger 4625 and generate 4771 on the domain controller instead, while still counting towards lockout. A base rule on 4625 alone misses a kerbrute spray from inside the network. Write a second base rule on 4771 with `Status` `0x18`, the wrong-password code, and feed it to the same `value_count` correlation on `TargetUserName`.

Raw failure counts per account in Entra ID overstate phones retrying an old password. Count distinct accounts instead. Smart lockout [ignores repeats of the last three bad password hashes](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/authentication/howto-password-smart-lockout.md), so such a phone fills the sign-in log without moving the lockout counter. Entra returns error 50053 for a locked account and also for sign-ins it blocks on IP and behaviour signals. A burst of `ResultType` 50053 across many accounts deserves its own rule.

Distributed sprays often share tooling even when they share no address. Peach Sandstorm sprayed thousands of organisations [from Tor addresses](https://www.microsoft.com/en-us/security/blog/2023/09/14/peach-sandstorm-password-spray-campaigns-enable-intelligence-collection-at-high-value-targets/) with a `go-http-client` user agent, almost only between 09:00 and 17:00 Iran Standard Time. A third correlation grouped by the user agent catches what the per-address rule misses.

## Prevention and testing

Require MFA on every sign-in page that faces the internet, then take away the passwords a spray tries. [Microsoft Entra Password Protection](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/authentication/concept-password-ban-bad-on-premises.md) rejects known weak passwords and your own banned terms, on premises too once its agent runs on every domain controller. A strict lockout threshold is a poor substitute, because the sprayer can use it to lock out the whole company.

To test the rule, fail twelve logons from one machine with account names that don't exist, so the test locks out no real user. Connect to the server by IP address. When you use its host name, Windows can try Kerberos first, and those failures aren't event 4625.

```powershell
1..12 | ForEach-Object {
  net use \\192.0.2.20\IPC$ /user:"contoso\spraytest$_" 'NotARealPassword1'
}
```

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
- [OpenSSH: PerSourcePenalties in sshd_config](https://github.com/openssh/openssh-portable/blob/master/sshd_config.5)
- [OpenSSH: account names in audit records](https://github.com/openssh/openssh-portable/blob/master/audit.c)
- [Proofpoint: TeamFiltration account takeover campaign (UNK_SneakyStrike)](https://www.proofpoint.com/us/blog/threat-insight/attackers-unleash-teamfiltration-account-takeover-campaign)
