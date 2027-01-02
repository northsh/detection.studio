# Honey credentials and canaries

> Plant a decoy service account, key or file, then alert on any use of it with no threshold.

Source: https://detection.studio/docs/deeper/honeytokens

> [!TIP] Page summary
> Create a user account with a believable SPN, a random password of 30 or more characters and no rights. Alert on any service ticket for it (event 4769, `ServiceName` is the decoy) and on any logon with it. Use no threshold and no allowlist, because no service uses that ticket.


Compare the two service accounts in the test events. Both look like SQL accounts, but only one serves an application. Watch what happens when someone requests a ticket for the decoy using a different encryption type.
```sigma live focus="6-16"
title: Kerberos activity for a decoy account
id: 7e3a9c51-2f4b-4d8e-a1c6-0b9d5e2f7a13
logsource:
  product: windows
  service: security
detection:
  selection_ticket:
    EventID: 4769
    ServiceName: svc_sqlreport
  selection_logon:
    EventID:
      - 4768
      - 4771
      - 4624
      - 4625
    TargetUserName: svc_sqlreport
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "roast, RC4", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "roast, AES", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "password tried", "EventID": 4771, "TargetUserName": "svc_sqlreport", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "real SQL service", "EventID": 4769, "ServiceName": "svc_sqlprod", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "app01$@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.15"},
  {"_expect": false, "_note": "domain controller", "EventID": 4769, "ServiceName": "DC01$", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.20"}
]
```

If you run Elastic, open the `esql@ecs_windows` tab to see where the account name ends up. The pipeline maps `ServiceName` to `service.name`.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4769, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) | A domain controller receives a request for a Kerberos service ticket, whether it grants or refuses it | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Service Ticket Operations" for success |
| [Security 4768, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) | A domain controller issues a Kerberos ticket-granting ticket, or refuses one for a reason other than failed pre-authentication | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Authentication Service" for success |
| [Security 4771, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771) | A domain controller refuses a ticket-granting ticket because the client's proof of identity failed, such as a wrong or expired password | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Authentication Service" for failure |
| [Security 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) | Windows creates a logon session on this computer for a user, computer or service | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Logon" for success |
| [Security 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) | A logon attempt on this computer fails, for any logon type and any reason | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Logon" for failure |
| [CloudTrail management events](https://detection.studio/docs/sources/aws#cloudtrail-event-triggers) | An identity or AWS service calls a supported API, or someone signs in to the AWS console, whether or not it succeeds | [A multi-region trail](https://detection.studio/docs/sources/aws#collecting-the-aws-logs) |

## Decoys on the Pyramid of Pain

<PyramidExplorer />

A decoy sits at the top of the [Pyramid of Pain](https://detection.studio/docs/behaviour). It describes what the attacker is after. Most detections sit in the middle, because they describe how a tool behaves and a new tool changes the behaviour. An attacker who wants service account hashes must request service tickets, and the decoy is in the SPN list with the real accounts. A careful one checks `lastLogonTimestamp` and `pwdLastSet` first, so reuse a retired service account if you have one, with its group memberships removed and a new password.

Decoys suit automated and AI-driven intrusions, which enumerate whatever they can reach. A human operator might pick two promising targets by hand, but an agent told to "find credentials" runs the query, gets every SPN account and roasts each one, because from its point of view skipping one gains nothing. An agent that [sweeps credential stores](https://detection.studio/docs/deeper/secrets-sweeps) tests each key it finds and opens every file called `passwords.xlsx`.

A decoy rule needs no tuning. There is no ticket encryption to reason about, no request rate and no baseline. The rule above has no `filter_*` block, and adding one would only hide attackers.

## Compared with an RC4 rule

The usual [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) rule keys on RC4 tickets. Cracking tools prefer them. The [SigmaHQ rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml) and [Splunk's version](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberoasting_spn_request_with_rc4_encryption.yml) both match event 4769 with `TicketEncryptionType` `0x17` and exclude machine accounts ending in `$`. The version below adds a [filter file](https://detection.studio/docs/filtering) for two legacy services that still use RC4.

```sigma live exercise focus="6-12"
title: Kerberoasting with RC4 tickets
id: 2b7c4e1a-8d3f-4a6b-9e2c-5f1a7d3b8c40
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
  filter_machine:
    ServiceName|endswith: '$'
  condition: selection and not filter_machine
level: medium
```
```json events
[
  {"_expect": true, "_note": "roast, RC4", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "roast, AES", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "NetApp filer", "EventID": 4769, "ServiceName": "svc_netapp", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "nas01$@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.31"},
  {"_expect": false, "_note": "old HR app", "EventID": 4769, "ServiceName": "svc_hrlegacy", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "hr02$@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.44"},
  {"_expect": false, "_note": "machine account", "EventID": 4769, "ServiceName": "WS01$", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.50"}
]
```
```yaml filter focus="6-10"
title: Legacy services that still use RC4
logsource:
  product: windows
  service: security
filter:
  rules:
    - 2b7c4e1a-8d3f-4a6b-9e2c-5f1a7d3b8c40 # Kerberoasting with RC4 tickets
  selection:
    ServiceName: svc_netapp
  condition: not selection
```

The old HR app alerts and the AES roast is missed. The app is not in the filter yet, and the attacker asked for an AES ticket. Before reading on, try to fix both. The AES roast is the harder one, because the rule still can't alert on every AES ticket in the domain.

> [!SUCCESS]- Show the answer
> Adding `svc_hrlegacy` to the filter fixes the HR app. The AES roast has no fix inside this rule. Every legacy service you discover goes into your filter, which slowly turns the filter into a list of the accounts most worth roasting. Dropping the encryption condition instead turns the rule into "any service ticket", one of the busiest events on a domain controller. The rule at the top of the page solves it. If you key on an account with no legitimate use, the encryption type stops mattering.
>
> The RC4 rule belongs at `informational`, as hunting input and as a steady push to retire RC4. The decoy is the one to page on.

## Designing the decoy

A good decoy looks like one of your real service accounts and has no rights if its password is cracked.

| Property | Do | Why |
| --- | --- | --- |
| Name | `svc_sqlreport`, matching your real naming scheme | Agents and humans both skip anything named `honey`, `decoy` or `canary` |
| SPN | `MSSQLSvc/sql-rpt01.contoso.com:1433`, a host that resolves | A roast is only requested for accounts that have an SPN |
| Password | 30 or more random characters, not reused | An uncrackable ticket keeps the attacker guessing while you respond |
| Rights | No group memberships, deny interactive and network logon | A decoy that works is a gift |
| Encryption | Leave RC4 enabled on the account | Some roasting tools target accounts without AES to stay quiet. You want to be picked |
| `description` | Something plausible, such as `SQL reporting, do not disable` | Real admins leave passwords there, so attackers read it closely |
| Audit | Kerberos Service Ticket Operations and Authentication Service, success and failure, on every DC | Without the audit policy the rule cannot fire |

Keep the decoy's name out of every allowlist, filter file and dashboard an attacker could read from a compromised share.

> [!NOTE] Built-in support
> Microsoft Defender for Identity alerts on any authentication associated with an account that carries its [Honeytoken entity tag](https://github.com/MicrosoftDocs/ATADocs/blob/main/ATPDocs/entity-tags.md), according to its documentation. The Sigma rule above gives you the same alert in any SIEM that collects Security events.

## The same idea elsewhere

Any credential or file with one unique value can work as a decoy, with a rule that matches that value and no threshold.

| Decoy | Where to plant it | Signal |
| --- | --- | --- |
| SPN account | Active Directory | 4769 with `ServiceName` set to the decoy |
| AWS access key | `.aws/credentials` on admin hosts, CI variables, old repos | Any CloudTrail event with that `userIdentity.accessKeyId` |
| File | `passwords.xlsx` on a file share | 4663 on the file, with a SACL that audits read access |
| Browser credential | Saved password for an internal site that does not exist | DNS or proxy request for that host |

Add a decoy AWS key next, planted where an intruder will look. Create an IAM user with no policies, issue a key, and alert on it. The key below is the AWS documentation example.

```sigma live focus="6-8"
title: Decoy AWS access key used
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    userIdentity.accessKeyId: AKIAIOSFODNN7EXAMPLE
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "key tested", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "ci-deploy-legacy"}, "sourceIPAddress": "203.0.113.77"},
  {"_expect": true, "_note": "access denied", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "ci-deploy-legacy"}, "sourceIPAddress": "203.0.113.77"},
  {"_expect": false, "_note": "real deploy key", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAI44QH8DHBEXAMPLE", "userName": "ci-deploy"}, "sourceIPAddress": "192.0.2.10"}
]
```

A decoy key has no permissions. Most calls made with it fail like the second event, and a rule that only looks at successful calls would miss them. `GetCallerIdentity` is the exception. AWS answers it without any permissions. How each SIEM stores CloudTrail fields is on the [AWS sources page](https://detection.studio/docs/coverage/telemetry#cloud-audit-logs). If you would rather not run the infrastructure, [Thinkst Canarytokens](https://github.com/thinkst/canarytokens) issues AWS keys, documents and DNS tokens that alert for you.

## Hunting tips

Put a decoy object in Active Directory as well as a decoy account. Give a fake user or group a SACL that audits reads, then alert on event 4662 whose `ObjectName` is that object's GUID. BloodHound and other LDAP collectors read every object, so the decoy fires during enumeration, before anyone requests a ticket. mdecrevoisier's rules below show both halves, the 4662 read and any 4624, 4768, 4769 or 5145 that names the decoy account.

Mint your AWS decoy keys in an account you own. Truffle Security says TruffleHog decodes the account ID inside an access key offline and flags keys that belong to known canarytokens.org accounts, so a careful intruder can spot a free canary key without calling AWS. A key from your own empty account looks like any other leaked key.

## Testing the decoys

Use each decoy once after you plant it, then every quarter and whenever the log pipeline changes. A decoy whose alert is broken looks the same as one that hasn't been touched.

The first command requests a service ticket for the decoy account, as a Kerberoasting tool would, and the second makes one AWS call with the decoy key from a profile you create for the test.

```powershell
klist get MSSQLSvc/sql-rpt01.contoso.com:1433
aws sts get-caller-identity --profile decoy
```

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Active Directory honeypot used for lateral movement](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-honeypot%20object%20usage%20detected.yaml) | mdecrevoisier/SIGMA-detection-rules | Logon, Kerberos and share events for a list of decoy accounts (experimental) |
| [Active Directory honeypot enumerated by a suspicious host](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-honeypot%20account%20discovery.yaml) | mdecrevoisier/SIGMA-detection-rules | 4662 reads of a decoy object's GUID during LDAP enumeration (experimental) |
| [Kerberoasting Activity - Initial Query](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml) | SigmaHQ/sigma | Successful RC4 service tickets outside machine accounts, the broad rule your decoy backs up |
| [DNS Query to External Service Interaction Domains](https://github.com/SigmaHQ/sigma/blob/master/rules/network/dns/net_dns_external_service_interaction_domains.yml) | SigmaHQ/sigma | DNS lookups of out-of-band services including `canarytokens.com`, which also fire when your own token trips |

## References

- [SigmaHQ: Suspicious Kerberos RC4 Ticket Encryption](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml)
- [Splunk Security Content: Kerberoasting SPN request with RC4 encryption](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberoasting_spn_request_with_rc4_encryption.yml)
- [Microsoft Defender for Identity: entity tags](https://github.com/MicrosoftDocs/ATADocs/blob/main/ATPDocs/entity-tags.md)
- [Thinkst Canarytokens](https://github.com/thinkst/canarytokens)
- [ATT&CK T1558.003: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [Truffle Security: Canaries](https://trufflesecurity.com/canaries)
- [mdecrevoisier: Active Directory honeypot rules](https://github.com/mdecrevoisier/SIGMA-detection-rules/tree/main/windows-active_directory)
