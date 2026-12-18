---
icon: hunt
title: Kerberoasting
description: Alert on RC4 service tickets for user service accounts, keyed on the service and never on the requester.
badges: ["4769", "kerberos", "filters"]
attack: ["T1558.003"]
---

> [!TIP] Do this
> 1. Alert on event 4769 with `TicketEncryptionType` `0x17`, excluding services that end in `$` and `krbtgt`. Never exclude on the requesting account.
> 2. Allow each legacy RC4 client in a [filter file](/docs/pipelines/filters) by service name and source IP, then set AES on that account.
> 3. Plant a [honey SPN](/docs/deeper/honeytokens) to catch roasts that ask for AES tickets.

## What a roast leaves

Any domain user can request a service ticket for any account with an SPN. Part of the ticket is encrypted with the service account's password hash, so the attacker cracks it offline. Cracking tools prefer RC4 (`0x17`), because an RC4 key is an unsalted NT hash. The domain controller logs each request as event 4769.

| Field | A roast | Why it matters |
| --- | --- | --- |
| `ServiceName` | `svc_sql` | The account whose password is at risk |
| `TargetUserName` | `jsmith@CONTOSO.COM` | The account that asked, in UPN form. A machine account when the attacker runs as SYSTEM |
| `TicketEncryptionType` | `0x17` | RC4. AES tickets are `0x11` and `0x12` |
| `Status` | `0x0` | A failed request returns no ticket to crack |
| `IpAddress` | `::ffff:198.51.100.40` | The client host |

Computer accounts and `krbtgt` have random passwords that nobody cracks, so tickets for them are noise. The rule below, [T1558.003](https://attack.mitre.org/techniques/T1558/003/), tries to remove machine noise and gets it wrong.

```sigma live targets="splunk,esql@ecs_windows" focus="6-13"
title: Kerberoasting with RC4 tickets
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_machine:
    TargetUserName|contains: '$@'
  condition: selection and not filter_machine
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker logged on as jsmith requests an RC4 ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user opens a share on a file server whose computer account still allows RC4", "EventID": 4769, "Status": "0x0", "ServiceName": "FS01$", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "A user renews an RC4 ticket-granting ticket with krbtgt", "EventID": 4769, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x60810010", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": true, "_note": "An attacker running as SYSTEM on WS05 requests an RC4 ticket for the backup service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_backup", "TargetUserName": "WS05$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.41"},
  {"_expect": false, "_note": "A user requests an AES ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"}
]
```

Three events are wrong: two noise tickets alert and the SYSTEM roast is missed. Before reading on, try to fix all three by changing which field the filter reads.

## Filter on the service

The account at risk is the service, so the exclusion belongs on `ServiceName`. An attacker who runs as SYSTEM on a compromised host authenticates with the computer account, and a filter on the requester hides exactly that attacker. [SigmaHQ's Kerberoasting Activity rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml) excludes `$@` in `TargetUserName` as well. I would drop that filter.

An old ERP middleware host still needs RC4 for `svc_erplegacy`. The filter file allows that service from that one host only, so a roast of the same account from anywhere else still alerts.

```sigma live targets="splunk,esql@ecs_windows" focus="11-15"
title: Kerberoasting with RC4 tickets
id: f82e82a4-3f99-4218-918c-fb310f88a757
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_main_machine:
    ServiceName|endswith: '$'
  filter_main_krbtgt:
    ServiceName: krbtgt
  condition: selection and not 1 of filter_main_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker logged on as jsmith requests an RC4 ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user opens a share on a file server whose computer account still allows RC4", "EventID": 4769, "Status": "0x0", "ServiceName": "FS01$", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "A user renews an RC4 ticket-granting ticket with krbtgt", "EventID": 4769, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x60810010", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": true, "_note": "An attacker running as SYSTEM on WS05 requests an RC4 ticket for the backup service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_backup", "TargetUserName": "WS05$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.41"},
  {"_expect": false, "_note": "The ERP middleware host requests its usual RC4 ticket for the legacy ERP account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "ERPAPP01$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.60"},
  {"_expect": true, "_note": "An attacker requests an RC4 ticket for the legacy ERP account from a workstation", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"}
]
```
```yaml filter focus="8-11"
title: ERP middleware still uses RC4
logsource:
  product: windows
  service: security
filter:
  rules:
    - f82e82a4-3f99-4218-918c-fb310f88a757 # Kerberoasting with RC4 tickets
  selection:
    ServiceName: svc_erplegacy
    IpAddress: '::ffff:192.0.2.60'
  condition: not selection
```

All six events pass. In the `esql@ecs_windows` tab, `ServiceName` becomes `service.name` while the other fields stay under `winlog.event_data`, so check both against your own index before you deploy.

## What I would deploy

Run this rule at `medium` and treat every filter entry as a ticket to fix the account: set `msDS-SupportedEncryptionTypes` to AES only, rotate the password, and delete the filter line. The filter file is then a short, shrinking list of accounts that need a long password.

The rule cannot see a roast that asks for AES, and dropping the encryption condition alerts on every service ticket in the domain. A [honey SPN](/docs/deeper/honeytokens) covers that gap with no threshold, so deploy both.

## References

- [SigmaHQ: Kerberoasting Activity, Initial Query](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml)
- [SigmaHQ: Suspicious Kerberos RC4 Ticket Encryption](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml)
- [Microsoft: Event 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [ATT&CK T1558.003: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
