---
icon: hunt
title: AS-REP roasting
description: Catch ticket requests for accounts that skip Kerberos pre-authentication, whichever cipher the attacker asks for.
badges: ["4768", "4738", "kerberos", "filters"]
attack: ["T1558.004"]
---

> [!TIP] Do this
> 1. Alert on successful event 4768 with `PreAuthType` `0`, and leave the encryption type out of the rule.
> 2. Alert on event 4738 when `UserAccountControl` contains `%%2096`, which is someone turning pre-authentication off.
> 3. Allow each legacy account that still needs it in a [filter file](/docs/pipelines/filters), by account and source IP.

## The attack

An account with "Do not require Kerberos preauthentication" set (`DONT_REQ_PREAUTH`, bit `4194304` in `userAccountControl`) will get a ticket-granting ticket from any domain controller without proving it knows the password. Part of that reply is encrypted with the account's key, so anyone on the network can request it and crack it offline. Rubeus does this with `asreproast`, and Impacket's `GetNPUsers.py` does it from a Linux box with no domain credentials at all if the attacker already has a list of usernames.

The domain controller records each request as event 4768. A normal logon carries `PreAuthType` `2` (an encrypted timestamp) or `15` to `17` for smart cards, while a roast carries `0`. The tools ask for RC4 (`0x17`) by default because RC4 cracks fastest, and that default is what most published rules key on. An operator who has read those rules asks for AES instead. Cracking gets slower but stays possible against a weak password, and the RC4 rule stays silent.

## The broken rule

This rule follows SigmaHQ's [Potential AS-REP Roasting via Kerberos TGT Requests](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberos_asrep_roasting.yml), which requires RC4.

```sigma live targets="splunk,esql@ecs_windows" focus="6-11"
title: AS-REP roasting
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
    ServiceName: krbtgt
    PreAuthType: '0'
    TicketEncryptionType: '0x17'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker runs Rubeus asreproast for svc_print with its default RC4 request", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "An attacker roasts the same account and asks for AES256 to dodge RC4 rules", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user logs on to a workstation with a password", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss", "PreAuthType": "2", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "An old RC4 client logs on with pre-authentication", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "kiosk01", "PreAuthType": "2", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.70"}
]
```

The AES roast gets through. Before reading on, try to change the rule so that both roasts alert and the two normal logons stay quiet.

## The fixed rule

`PreAuthType` `0` on a successful request is the roast itself, so the encryption type adds nothing except a way around the rule. Dropping it catches the AES request, and RC4 clients that do pre-authenticate still never match.

The one account Contoso cannot fix is `svc_scanfeed`, which a document scanner from 2012 uses to authenticate without pre-authentication. The filter file allows it from the scanner's own address. A roast of the same account from a workstation still alerts, and that is the request an attacker would make, because the account shows up in any query for roastable users.

```sigma live targets="splunk,esql@ecs_windows" focus="7-11"
title: AS-REP roasting
id: 4f1c2a8e-7b3d-4e9a-a6c5-1d8e2f7b9c30
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
    ServiceName: krbtgt
    PreAuthType: '0'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker runs Rubeus asreproast for svc_print with its default RC4 request", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "An attacker roasts the same account and asks for AES256 to dodge RC4 rules", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user logs on to a workstation with a password", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss", "PreAuthType": "2", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "An old RC4 client logs on with pre-authentication", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "kiosk01", "PreAuthType": "2", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.70"},
  {"_expect": false, "_note": "The document scanner authenticates as its legacy account", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_scanfeed", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.80"},
  {"_expect": true, "_note": "An attacker roasts the scanner account from a workstation", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_scanfeed", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"}
]
```
```yaml filter focus="8-10"
title: Contoso document scanner skips pre-authentication
logsource:
  product: windows
  service: security
filter:
  rules:
    - 4f1c2a8e-7b3d-4e9a-a6c5-1d8e2f7b9c30 # AS-REP roasting
  selection:
    TargetUserName: svc_scanfeed
    IpAddress: '::ffff:192.0.2.80'
  condition: not selection
```

All six events pass. Look at the `esql@ecs_windows` tab before you deploy: the pipeline moves `TargetUserName` and `IpAddress` to ECS fields, so the filter compares whatever your Winlogbeat or Elastic Agent integration writes there.

## Turning the flag on first

A careful operator does not wait for a roastable account to exist. With `GenericWrite` over a user, found with the queries on the [LDAP reconnaissance](/docs/deeper/ldap-recon) page, they set `DONT_REQ_PREAUTH` on a privileged account, roast it, and clear the flag a minute later. The 4768 rule catches the roast itself, and the change leaves event 4738 on the domain controller, which Windows writes with the string code `%%2096` for "Don't Require Preauth - Enabled". The test below follows Splunk's [Kerberos Pre-Authentication Flag Disabled in UserAccountControl](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberos_pre_authentication_flag_disabled_in_useraccountcontrol.yml).

```sigma live targets="splunk,esql@ecs_windows" focus="6-8"
title: Kerberos pre-authentication turned off for an account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4738
    UserAccountControl|contains: '%%2096'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker with GenericWrite turns off pre-authentication on adm_jdoe", "EventID": 4738, "SubjectUserName": "jsmith", "TargetUserName": "adm_jdoe", "UserAccountControl": "%%2096"},
  {"_expect": false, "_note": "The helpdesk resets a password, which leaves UserAccountControl unchanged", "EventID": 4738, "SubjectUserName": "hd_amoss", "TargetUserName": "amoss", "UserAccountControl": "-"}
]
```

I would run this at `high` with no filter at all. Nobody in a modern domain should be turning pre-authentication off, so each hit is either an attacker or a change request that ought to be challenged.

## Severity and blind spots

I run the 4768 rule at `medium` and treat every filter entry as a debt: the better fix for `svc_scanfeed` is a 25-character password and a replacement scanner. If your domain has no account with the flag set, raise the rule to `high`, because any hit is then an account someone changed for the purpose.

Neither rule sees an attacker who already holds the hash from a backup or an old dump and cracks it offline. Find the exposure before they do with `Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`, and pair the rule with a [honey account](/docs/deeper/honeytokens) that has the flag set and a long random password, so the first roast of that account pages someone.

## References

- [SigmaHQ: Potential AS-REP Roasting via Kerberos TGT Requests](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberos_asrep_roasting.yml)
- [Splunk: Kerberos Pre-Authentication Flag Disabled in UserAccountControl](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberos_pre_authentication_flag_disabled_in_useraccountcontrol.yml)
- [Microsoft: Event 4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [Rubeus: AS-REP roasting](https://github.com/GhostPack/Rubeus#asreproast)
- [ATT&CK T1558.004: AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/)
