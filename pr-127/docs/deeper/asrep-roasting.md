# AS-REP roasting

> Catch ticket requests for accounts that skip Kerberos pre-authentication, whichever cipher the attacker asks for.

Source: https://detection.studio/docs/deeper/asrep-roasting

> [!TIP] Page summary
> - Alert on successful event 4768 with `PreAuthType` `0`, and leave the encryption type out of the rule.
> - Alert on event 4738 when `UserAccountControl` contains `%%2096`, which is someone turning pre-authentication off.
> - Allow each legacy account that still needs it in a [filter file](https://detection.studio/docs/filtering), by account and source IP.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4768, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) | A domain controller issues a Kerberos ticket-granting ticket, or refuses one for a reason other than failed pre-authentication | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Authentication Service" for success |
| [Security 4738, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738) | An attribute of a user account changes, in the domain or in a computer's local account database | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "User Account Management" for success |

## The attack

An account with "Do not require Kerberos preauthentication" set lets anyone on the network try to crack its password offline. Any domain controller answers a ticket-granting ticket request for it without proof of the password, and part of that reply is encrypted with the account's key. The flag is `DONT_REQ_PREAUTH`, bit `4194304` in `userAccountControl`. Rubeus requests that reply with `asreproast`, and Impacket's `GetNPUsers.py` does it from a Linux box with no domain credentials at all if the attacker already has a list of usernames.

Event 4768 on the domain controller separates a roast from a normal logon by `PreAuthType`. A roast carries `0`, while a logon carries `2` (an encrypted timestamp) or `15` to `17` for smart cards. The tools ask for RC4 (`0x17`) by default. It cracks fastest, and that default is what most published rules key on. If the operator has read those rules, they'll ask for AES instead. Cracking gets slower but stays possible against a weak password. The RC4 rule stays silent.

## Common rule failures

The rule below requires RC4, as SigmaHQ's [Potential AS-REP Roasting via Kerberos TGT Requests](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberos_asrep_roasting.yml) and most other published rules do.

```sigma live exercise focus="6-11"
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

## How to fix it

> [!SUCCESS]- Show the answer
> `PreAuthType` `0` on a successful request is the roast itself. The encryption type adds nothing except a way around the rule. Drop it, and drop `ServiceName: krbtgt` too, for the reason in [Service tickets without pre-authentication](#service-tickets-without-pre-authentication). The AES request now alerts, and RC4 clients that pre-authenticate still don't match. Rubeus's `asreproast` also takes a `/des` switch, a third cipher that an RC4 rule would miss in the same way.
>
> Say the one account you can't fix is `svc_scanfeed`, which a document scanner from 2012 uses to authenticate without pre-authentication. Your filter file allows it from the scanner's own address, and a roast of the same account from a workstation still alerts. An attacker would make that same request, because the account shows up in any query for roastable users.

```sigma live focus="7-10"
title: AS-REP roasting
id: 4f1c2a8e-7b3d-4e9a-a6c5-1d8e2f7b9c30
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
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

Before you deploy the filter on Elastic, check how Winlogbeat or Elastic Agent maps `TargetUserName` and `IpAddress` into ECS. Compare the field names in the `esql@ecs_windows` tab with the ones your integration fills in.

## Turning the flag on first

A careful operator does not wait for a roastable account to exist. With `GenericWrite` over a user, found with the queries on the [LDAP reconnaissance](https://detection.studio/docs/deeper/ldap-recon) page, they set `DONT_REQ_PREAUTH` on a privileged account, roast it, and clear the flag a minute later. The 4768 rule catches the roast itself. The change also leaves event 4738 on the domain controller, which Windows writes with the string code `%%2096` for "Don't Require Preauth - Enabled". The test below follows Splunk's [Kerberos Pre-Authentication Flag Disabled in UserAccountControl](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberos_pre_authentication_flag_disabled_in_useraccountcontrol.yml).

```sigma live focus="6-8"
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

Keep the 4738 rule at `high` and leave it unfiltered. A modern domain should have little reason to turn off pre-authentication. If you can trace an alert to a change request, challenge that request. Otherwise, treat the change as a possible intrusion.

## Severity and blind spots

Run the 4768 rule at `medium`, and raise it to `high` once your domain has no account with the flag set. Any hit is then an account someone changed for the purpose. Every filter entry is a debt. The better fix for `svc_scanfeed` is a 25-character password and a replacement scanner.

Neither rule sees an attacker who already holds the hash from a backup or an old dump and cracks it offline. Find the exposure before they do with `Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`, and pair the rule with a [honey account](https://detection.studio/docs/deeper/honeytokens) that has the flag set and a long random password, so the first roast of that account pages someone.

## Service tickets without pre-authentication

A roastable account also opens a route to Kerberoasting with no password. `Rubeus.exe kerberoast /nopreauth:svc_print /spns:spns.txt` sends AS-REQs that ask for each service directly instead of for `krbtgt`. The Rubeus README notes that this leaves event 4768 rather than the 4769 that Kerberoasting rules watch. Charlie Clark at Semperis published the technique in 2022, and the attacker needs only the roastable account's name and a list of target accounts.

SigmaHQ's rule pins `ServiceName` to `krbtgt`. It can skip these requests. The fixed rule above leaves the service out, because a successful AS request with `PreAuthType` `0` deserves an alert whichever service it names.

## Testing with Atomic Red Team

Turn pre-authentication off for one lab account. The second rule should alert on event 4738. Then run the [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand), which uses Rubeus to request a ticket for each account like it, and the first rule should alert on event 4768.

```powershell
$guid = '615bd568-2859-41b5-9aed-61f6a88e48dd'
Set-ADAccountControl -Identity lab-asrep -DoesNotRequirePreAuth $true
Invoke-AtomicTest T1558.004 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1558.004 -TestGuids $guid
Set-ADAccountControl -Identity lab-asrep -DoesNotRequirePreAuth $false
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Rubeus asreproast](https://detection.studio/labs/replay?test=T1558.004-1) | 2, up to medium |
| [WinPwn - PowerSharpPack - Kerberoasting Using Rubeus](https://detection.studio/labs/replay?test=T1558.004-3) | 4, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Kerberos AS-REP Roasting ticket request detected](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-Kerberos%20AS-REP%20Roasting.yaml) | mdecrevoisier/SIGMA-detection-rules | The same 4768 test with no cipher condition, keyed on the `krbtgt` SID ending `-502` and excluding domain controller addresses, experimental |
| [Account set with Kerberos pre-authentication not required](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-user%20set%20with%20Kerberos%20pre-authentication%20not%20required%20%28AS-REP%20Roasting%29.yaml) | mdecrevoisier/SIGMA-detection-rules | Event 4738 with `UserAccountControl` equal to `%%2096`, an exact match where this page uses `contains`, experimental |
| [Get-ADUser Enumeration Using UserAccountControl Flags](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_as_rep_roasting.yml) | SigmaHQ/sigma | The search for roastable accounts before the roast, a script block filtering on bit `4194304` |
| [Potential Active Directory Reconnaissance/Enumeration Via LDAP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/ldap/win_ldap_recon.yml) | SigmaHQ/sigma | The same search over LDAP, including the `4194304` matching-rule filter, from the LDAP client debug channel |
| [HackTool - Rubeus Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_rubeus.yml) | SigmaHQ/sigma | `asreproast` on a Rubeus command line, stable, and blind to a renamed or in-memory build |
| [HackTool - Impacket Tools Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_impacket_tools.yml) | SigmaHQ/sigma | Compiled Impacket binaries such as `GetNPUsers_windows.exe` run on a Windows host |

## References

- [SigmaHQ: Potential AS-REP Roasting via Kerberos TGT Requests](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberos_asrep_roasting.yml)
- [Splunk: Kerberos Pre-Authentication Flag Disabled in UserAccountControl](https://github.com/splunk/security_content/blob/develop/detections/endpoint/kerberos_pre_authentication_flag_disabled_in_useraccountcontrol.yml)
- [Microsoft: Event 4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [Rubeus: AS-REP roasting](https://github.com/GhostPack/Rubeus#asreproast)
- [ATT&CK T1558.004: AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/)
- [Will Schroeder: Roasting AS-REPs](https://www.harmj0y.net/blog/activedirectory/roasting-as-reps/)
- [Semperis: New Attack Paths? AS Requested Service Tickets](https://www.semperis.com/blog/new-attack-paths-as-requested-sts/)
- [Compass Security: Kerberos, part 3, AS-REP roasting](https://www.compass-security.com/fileadmin/Research/Presentations/2025_03_Kerberos_Deep_Dive_P3_AS-REP_Roasting.pdf)
