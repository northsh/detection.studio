---
icon: target
title: Honey credentials and canaries
description: Plant a decoy service account, key or file, then alert on any use of it with no threshold.
badges: ["4769", "kerberoasting", "decoys", "filters"]
---

> [!TIP] Do this
> Create a user account with a believable SPN, a random password of 30 or more characters and no rights. Alert on any service ticket for it (event 4769, `ServiceName` is the decoy) and on any logon with it. No threshold and no allowlist: nothing legitimate ever asks for that ticket.

```sigma live targets="splunk,esql@ecs_windows" focus="6-16"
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

The `esql@ecs_windows` tab shows that the Elastic pipeline maps `ServiceName` to `service.name`.

## Decoys on the Pyramid of Pain

Most detections sit in the middle of the [Pyramid of Pain](/docs/method), because they describe how a tool behaves and a new tool changes the behaviour. A decoy sits at the top, because it describes what the attacker is after rather than how they get it. An attacker who wants service account hashes must request service tickets, and an attacker who enumerates every SPN in the domain cannot tell the decoy from a real one without asking for it.

That makes decoys a good fit for you against automated and AI-driven intrusions, which enumerate whatever they can reach. A human operator might pick two promising targets by hand, but an agent told to "find credentials" runs the query, gets every SPN account and roasts each one, because from its point of view skipping one gains nothing. The same holds for an agent that [sweeps credential stores](/docs/deeper/secrets-sweeps) and tests each key it finds, or opens every file called `passwords.xlsx`. The more thorough the attacker, the more certain the alert.

The rule also needs no tuning, since there is no ticket encryption to reason about, no request rate and no baseline. That's why the rule above has no `filter_*` block, and why you shouldn't give it one.

## The broken version

To see why the decoy is worth your effort, compare it with the usual [Kerberoasting](/docs/deeper/kerberoasting) rule, which keys on RC4 tickets because cracking tools prefer them. The [SigmaHQ rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml) and [Splunk's version](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberoasting_spn_request_with_rc4_encryption.yml) both match event 4769 with `TicketEncryptionType` `0x17` and exclude machine accounts ending in `$`. The version below adds a [filter file](/docs/pipelines/filters) for two legacy services that still use RC4.

```sigma live targets="splunk,esql@ecs_windows" focus="6-12"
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

Two events are wrong. The old HR app alerts, because it is not in the filter yet, and the AES roast is missed, because the attacker asked for an AES ticket. Before reading on, try to fix both problems. If you add `svc_hrlegacy` to the filter, that fixes the first. Then ask yourself what would fix the second without alerting on every AES ticket in the domain.

You won't find a fix inside this rule. Every legacy service you discover goes into your filter, which slowly turns the filter into a list of the accounts most worth roasting. Dropping the encryption condition instead turns the rule into "any service ticket", one of the busiest events on a domain controller. Your way out is the rule at the top of the page. If you key on an account with no legitimate use, the encryption type stops mattering.

The RC4 rule belongs at `informational`, as hunting input and as a steady push to retire RC4, and the decoy is the one to page on.

## Designing the decoy

| Property | Do | Why |
| --- | --- | --- |
| Name | `svc_sqlreport`, matching your real naming scheme | Agents and humans both skip anything named `honey`, `decoy` or `canary` |
| SPN | `MSSQLSvc/sql-rpt01.contoso.com:1433`, a host that resolves | A roast is only requested for accounts that have an SPN |
| Password | 30 or more random characters, not reused | An uncrackable ticket keeps the attacker guessing while you respond |
| Rights | No group memberships, deny interactive and network logon | A decoy that works is a gift |
| Encryption | Leave RC4 enabled on the account | Some roasting tools target accounts without AES to stay quiet. You want to be picked |
| `description` | Something plausible, such as `SQL reporting, do not disable` | Real admins leave passwords there, so attackers read it closely |
| Audit | Kerberos Service Ticket Operations and Authentication Service, success and failure, on every DC | Without the audit policy the rule cannot fire |

You should keep the decoy's name out of every allowlist, filter file and dashboard an attacker could read from a compromised share, as a decoy the attacker knows about is only an account. Then request a ticket for it yourself once a quarter from a test host and confirm the alert arrives, as on the [testing page](/docs/first-rule#prove-it-with-events).

> [!NOTE] Built-in support
> Microsoft Defender for Identity has a [Honeytoken entity tag](https://github.com/MicrosoftDocs/ATADocs/blob/main/ATPDocs/entity-tags.md). Its documentation says any authentication associated with a tagged account triggers an alert. The Sigma rule above gives you the same alert in any SIEM that collects Security events.

## The same idea elsewhere

The SPN account is one instance of a general pattern, a credential or file with one unique value and a rule that matches that value with no threshold. You can use the same pattern across your estate.

| Decoy | Where to plant it | Signal |
| --- | --- | --- |
| SPN account | Active Directory | 4769 with `ServiceName` set to the decoy |
| AWS access key | `.aws/credentials` on admin hosts, CI variables, old repos | Any CloudTrail event with that `userIdentity.accessKeyId` |
| File | `passwords.xlsx` on a file share | 4663 on the file, with a SACL that audits read access |
| Browser credential | Saved password for an internal site that does not exist | DNS or proxy request for that host |

The cloud key is the one you should add next. Create an IAM user with no policies, issue a key, plant it where an intruder will look, and alert on that key. The key below is the AWS documentation example.

```sigma live targets="splunk,esql" focus="6-8"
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

Pay attention to the second event. A decoy key has no permissions, so every call made with it fails, and a rule that only looks at successful calls would miss each one. How each SIEM stores CloudTrail fields is on the [AWS sources page](/docs/sources#cloud-audit-logs). If you would rather not run the infrastructure, [Thinkst Canarytokens](https://github.com/thinkst/canarytokens) issues AWS keys, documents and DNS tokens that alert for you.

## References

- [SigmaHQ: Suspicious Kerberos RC4 Ticket Encryption](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml)
- [Splunk Security Content: Kerberoasting SPN request with RC4 encryption](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberoasting_spn_request_with_rc4_encryption.yml)
- [Microsoft Defender for Identity: entity tags](https://github.com/MicrosoftDocs/ATADocs/blob/main/ATPDocs/entity-tags.md)
- [Thinkst Canarytokens](https://github.com/thinkst/canarytokens)
- [ATT&CK T1558.003: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
