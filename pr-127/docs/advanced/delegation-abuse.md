# Kerberos delegation abuse

> Catch resource-based constrained delegation attacks through the machine account, the attribute write and the S4U service tickets on your domain controllers.

Source: https://detection.studio/docs/advanced/delegation-abuse

> [!TIP] Page summary
> - Alert on every 5136 that adds a value to `msDS-AllowedToActOnBehalfOfOtherIdentity`, machine account writers included, and keep the RBCD links your admins set up in a [filter file](https://detection.studio/docs/filtering).
> - Alert on event 4741 from any account other than your domain join accounts, then set `ms-DS-MachineAccountQuota` to 0 so ordinary users can't create computers.
> - Alert on event 4769 with a `TransmittedServices` value, and list the front-end services you delegate on purpose in the same filter file.
> - Require LDAP signing and LDAPS channel binding on your domain controllers. Without them, a relayed computer account can write its own RBCD attribute.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 5136, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) | An attribute of an Active Directory object is written and the object's SACL audits writes to that attribute | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Directory Service Changes" for success, plus [an auditing entry](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) on the object |
| [Security 4741, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4741) | A new computer object is created in the domain, by a domain join, an admin tool or an attacker's script | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Computer Account Management" for success |
| [Security 4769, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) | A domain controller receives a request for a Kerberos service ticket, whether it grants or refuses it | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Service Ticket Operations" for success |

## Delegation types

A service can use Kerberos delegation to act on a user's behalf when it contacts another service. To work out which kind of delegation changed, look at the attribute in the event. Each of the three kinds uses a different one.

| Type | Configured on | Attribute or flag | Change event | Attacker use |
| --- | --- | --- | --- | --- |
| Unconstrained | The front-end host | `TRUSTED_FOR_DELEGATION` in `userAccountControl` | 4742 with `%%2093` | Caches the TGT of users who connect, a coerced DC's included |
| Constrained | The front-end account | `msDS-AllowedToDelegateTo` | 4742 or 4738, 5136 | S4U tickets to the SPNs in the list |
| Resource-based (RBCD) | The back-end resource | `msDS-AllowedToActOnBehalfOfOtherIdentity` | 5136 | Any writer picks who may impersonate users to the host |

RBCD is the one an ordinary account can set up, because the other two need `SeEnableDelegationPrivilege`. Writing the attribute needs write access to the target computer object, which the computer account itself has, and the account named in it normally needs an SPN, which any new computer account gets. With those two pieces, the attacker's account asks the domain controller for an S4U2Self ticket as `Administrator`, then turns it into an S4U2Proxy ticket for `host/` or `cifs/` on the target.

## The campaign

KrbRelayUp, released in 2022, packaged the whole chain into one binary. Its README calls it "a universal no-fix local privilege escalation in windows domain environments where LDAP signing is not enforced (the default settings)". The tool coerces the local computer account into Kerberos authentication, relays it to LDAP, writes RBCD on the computer's own object, and uses the ticket to create a SYSTEM service.

> [!FIELD] Microsoft 365 Defender Research Team, 2022
> Microsoft describes four stages that turn a computer account into a SYSTEM service. The attacker acquires a resource (usually a new computer account), modifies `msDS-AllowedToActOnBehalfOfOtherIdentity` through a Kerberos relay to LDAP, requests S4U2Self and S4U2Proxy tickets as an administrator for the host SPN, and asks the Service Control Manager for the service. `ms-DS-MachineAccountQuota` is 10 by default. Defender for Identity raises "Suspicious edit of the Resource Based Constrained Delegation Attribute by a machine account (KrbRelayUp)".

Before you exclude routine updates from machine accounts, look at the writer in Microsoft's alert name. The machine account that made the change is the account many home-grown RBCD rules would ignore.

## Attack chain

<Flow title="KrbRelayUp on workstation WS042" :steps="[
  { label: 'Domain user', kind: 'account', sub: 'foothold on WS042', group: 'WS042' },
  { label: 'Machine account', kind: 'account', sub: 'KRBRELAYUP$, event 4741', via: 'LDAP add', group: 'Domain controller' },
  { label: 'RBCD write', kind: 'action', sub: 'relayed WS042$, event 5136', via: 'Kerberos relay', group: 'Domain controller', accent: true },
  { label: 'S4U tickets', kind: 'action', sub: 'as Administrator, event 4769', group: 'Domain controller' },
  { label: 'Ticket use', kind: 'action', via: 'host or cifs SPN', branches: [
    { label: 'SYSTEM service', kind: 'action', sub: 'local escalation, 4697' },
    { label: 'Remote host', kind: 'host', sub: 'cifs on a server' },
  ] },
]" />

## Common rule failures

A common first RBCD rule drops machine account writers, as computers update their own objects all day. Try it against a KrbRelayUp run, an `rbcd.py` run from a Linux box, an admin's planned RBCD link, and the cleanup that removes the attacker's entry.

```sigma live exercise focus="7-12"
title: RBCD attribute written by a user
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-AllowedToActOnBehalfOfOtherIdentity'
  filter_machine:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_machine
level: high
```
```json events
[
  {"_expect": true, "_note": "KrbRelayUp relays WS042$ to LDAP and writes RBCD on WS042 itself", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3101)", "OperationType": "%%14674"},
  {"_expect": true, "_note": "rbcd.py from a Linux host, using hd_mlee's GenericWrite over SRV-FILE01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "The AD team lets SRV-APP01 delegate to the SQL server, as planned in the change ticket", "EventID": 5136, "SubjectUserName": "adm_kreyes", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-2210)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "rbcd.py removes its entry from SRV-FILE01 after the attack", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14675"}
]
```

The rule misses KrbRelayUp, fires on the planned change and raises a second alert for the cleanup. Before reading on, try to fix all three without losing the `rbcd.py` write.

## How to fix it

> [!SUCCESS]- Show the answer
> Match the attribute and "Value Added" (`%%14674`, the same code the [shadow credentials](https://detection.studio/docs/deeper/shadow-credentials) rule uses), keep every writer, and move the planned link into a filter file pinned to both the admin and the target object. A writer name alone would let that admin's stolen session add RBCD anywhere.

```sigma live focus="7-11"
title: RBCD attribute added to a computer
id: 2f6d9c1e-8a4b-4e7f-b3d0-5c9a1e7f2b64
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    OperationType: '%%14674'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "KrbRelayUp relays WS042$ to LDAP and writes RBCD on WS042 itself", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3101)", "OperationType": "%%14674"},
  {"_expect": true, "_note": "rbcd.py from a Linux host, using hd_mlee's GenericWrite over SRV-FILE01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "The AD team lets SRV-APP01 delegate to the SQL server, as planned in the change ticket", "EventID": 5136, "SubjectUserName": "adm_kreyes", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-2210)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "rbcd.py removes its entry from SRV-FILE01 after the attack", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14675"},
  {"_expect": true, "_note": "A stolen adm_kreyes session adds RBCD to a domain controller", "EventID": 5136, "SubjectUserName": "adm_kreyes", "ObjectDN": "CN=DC01,OU=Domain Controllers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3101)", "OperationType": "%%14674"}
]
```
```yaml filter focus="8-11"
title: Planned RBCD links
logsource:
  product: windows
  service: security
filter:
  rules:
    - 2f6d9c1e-8a4b-4e7f-b3d0-5c9a1e7f2b64 # RBCD attribute added to a computer
  sql_link:
    SubjectUserName: adm_kreyes
    ObjectDN: 'CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com'
  condition: not sql_link
```

The fixed rule stays quiet unless a SACL audits writes to the attribute. mdecrevoisier's RBCD rule asks for "Write all properties" auditing on the domain partition, and the [shadow credentials](https://detection.studio/docs/deeper/shadow-credentials#how-to-fix-it) page shows the same gap for user objects.

### New machine accounts

The attacker's account comes from `ms-DS-MachineAccountQuota`, which lets any domain user create 10 computers. Event 4741 records the creator in `SubjectUserName`. Your domain join service account and an offline domain join connector are the expected creators, and anything else is either a help desk habit to fix or an attacker.

```sigma live focus="7-8"
title: Computer account created outside the join accounts
id: 7b3e1a9d-4c6f-4b2e-9d8a-1f5c7e3b9a20
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4741
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "KrbRelayUp -c creates KRBRELAYUP$ as the logged-on user", "EventID": 4741, "SubjectUserName": "jdoe", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1104", "TargetUserName": "KRBRELAYUP$", "SamAccountName": "KRBRELAYUP$"},
  {"_expect": true, "_note": "A help desk analyst joins a laptop with their own account", "EventID": 4741, "SubjectUserName": "hd_mlee", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1311", "TargetUserName": "WS101$", "SamAccountName": "WS101$"},
  {"_expect": false, "_note": "The domain join account used by the build task sequence", "EventID": 4741, "SubjectUserName": "svc_domainjoin", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-2001", "TargetUserName": "WS102$", "SamAccountName": "WS102$"},
  {"_expect": false, "_note": "The offline domain join connector creates an Autopilot device", "EventID": 4741, "SubjectUserName": "ODJCONN01$", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-2002", "TargetUserName": "AP-7F3K2$", "SamAccountName": "AP-7F3K2$"}
]
```
```yaml filter focus="8-12"
title: Domain join accounts
logsource:
  product: windows
  service: security
filter:
  rules:
    - 7b3e1a9d-4c6f-4b2e-9d8a-1f5c7e3b9a20 # Computer account created outside the join accounts
  join_accounts:
    SubjectUserName:
      - svc_domainjoin
      - ODJCONN01$
  condition: not join_accounts
```

### S4U2Proxy service tickets

The ticket request is the step every RBCD and constrained delegation attack shares, however the attribute got written. In event 4769, `TransmittedServices` holds the account that passed the ticket on, and it stays empty for ordinary requests. Microsoft's reference calls the field a list of SPNs, so check one of your own delegated tickets for the `@` the rule matches. Your web front ends that delegate to SQL produce the same event, so list them by name.

```sigma live focus="7-13"
title: S4U2Proxy ticket issued
id: c1a8e5f2-3d7b-4a9c-8e6f-2b4d9a7c1e53
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TransmittedServices|contains: '@'
  filter_krbtgt:
    ServiceName: 'krbtgt'
  condition: selection and not filter_krbtgt
level: medium
```
```json events
[
  {"_expect": true, "_note": "S4U2Proxy as Administrator to WS042 through KRBRELAYUP$", "EventID": 4769, "Status": "0x0", "ServiceName": "WS042$", "TargetUserName": "Administrator@CONTOSO.COM", "TransmittedServices": "KRBRELAYUP$@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.42"},
  {"_expect": false, "_note": "S4U2Self, KRBRELAYUP$ asks for a ticket to itself", "EventID": 4769, "Status": "0x0", "ServiceName": "KRBRELAYUP$", "TargetUserName": "KRBRELAYUP$@CONTOSO.COM", "TransmittedServices": "-", "IpAddress": "::ffff:198.51.100.42"},
  {"_expect": false, "_note": "The intranet app pool delegates amoss to SQL, as designed", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "amoss@CONTOSO.COM", "TransmittedServices": "svc_web@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.20"},
  {"_expect": false, "_note": "A user opens a file share", "EventID": 4769, "Status": "0x0", "ServiceName": "SRV-FILE01$", "TargetUserName": "amoss@CONTOSO.COM", "TransmittedServices": "-", "IpAddress": "::ffff:192.0.2.51"}
]
```
```yaml filter focus="8-9"
title: Planned delegation front ends
logsource:
  product: windows
  service: security
filter:
  rules:
    - c1a8e5f2-3d7b-4a9c-8e6f-2b4d9a7c1e53 # S4U2Proxy ticket issued
  web_front_end:
    TransmittedServices: 'svc_web@CONTOSO.COM'
  condition: not web_front_end
```

## Hunting tips

- Join the three events. A 4741 by a user, a 5136 naming the new account's SID within the hour, and a 4769 with that account in `TransmittedServices` is the full chain, and each one alone is a weaker alert.
- Read `TargetUserName` on S4U2Proxy tickets, once a planned one in your log shows that it names the impersonated user. Microsoft's reference describes it as the requesting account. Delegation to a workstation as `Administrator` or a Tier 0 account is rare in most domains, and you can put those accounts in "Protected Users", though KrbRelayUp's README says its S4U2Self path bypasses that for local escalation.
- On the target host, look for a loopback Kerberos network logon (4624 from `127.0.0.1` or `::1`) followed by a 4697 service install in the same logon session. Elastic ships that pairing as a rule for KrbRelayUp's last step.
- List RBCD links and review each one:
  ```powershell
  Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)'
  ```
  An entry naming a computer account that a user created is a finding.
- Watch 4742 for `%%2093`, unconstrained delegation turned on. A host with it is the landing point for [coercion](https://detection.studio/docs/deeper/coercion). Coerce a domain controller to it and the DC's TGT is cached there, which leads to [DCSync](https://detection.studio/docs/deeper/dcsync).
- The same relay can write `msDS-KeyCredentialLink` instead ([shadow credentials](https://detection.studio/docs/deeper/shadow-credentials)) or target AD CS web enrollment ([AD CS abuse](https://detection.studio/docs/deeper/adcs-abuse)). KrbRelayUp supports both, so cover all three.

## Lab plan

> [!NOTE] Labs
> Each step should produce the telemetry listed, which the upcoming Labs runs will record to test the rules above. The steps run in the lab domain `lab.example.com`.

| Step | Tool or command | Telemetry expected | Rule that should fire |
| --- | --- | --- | --- |
| 1 | `addcomputer.py -computer-name LABRBCD$ lab.example.com/jdoe` (Impacket) | 4741 by `jdoe` on the DC | Computer account created outside the join accounts |
| 2 | `rbcd.py -delegate-from LABRBCD$ -delegate-to WS042$ -action write lab.example.com/hd_mlee` | 5136 "Value Added" on `CN=WS042` | RBCD attribute added to a computer |
| 3 | `getST.py -spn cifs/ws042.lab.example.com -impersonate Administrator lab.example.com/LABRBCD$` | 4769 for S4U2Self, then 4769 with `TransmittedServices` | S4U2Proxy ticket issued |
| 4 | `KrbRelayUp.exe full -c` on WS042, as a domain user | 4741, 5136 written by `WS042$`, 4624 loopback Kerberos, 4697 | All three rules, plus Elastic's service creation rule |
| 5 | `rbcd.py -action remove` with the step 2 arguments | 5136 "Value Deleted" | None, used for the add and remove hunt |
| 6 | `Set-ADComputer UNC01 -TrustedForDelegation $true` | 4742 with `%%2093` | mdecrevoisier's unconstrained delegation rule below |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Active Directory User Backdoors](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_alert_ad_user_backdoors.yml) | SigmaHQ/sigma | 5136 on `msDS-AllowedToActOnBehalfOfOtherIdentity` or `msDS-AllowedToDelegateTo`, and 4738 with `AllowedToDelegateTo` set (test) |
| [Add or Remove Computer from DC](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_add_remove_computer.yml) | SigmaHQ/sigma | Every 4741 and 4743, low severity (test) |
| [HackTool - KrbRelayUp Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_krbrelayup.yml) | SigmaHQ/sigma | KrbRelayUp by image name or its `relay`, `krbscm` and `spawn` flags (test) |
| [HackTool - Rubeus Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_rubeus.yml) | SigmaHQ/sigma | Rubeus command lines, including `s4u /user:` and `s4u /ticket:` (stable) |
| [HackTool - RemoteKrbRelay Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_krbrelay_remote.yml) | SigmaHQ/sigma | RemoteKrbRelay flags, including its `-rbcd` LDAP mode (test) |
| [Potential Unconstrained Delegation Discovery Via Get-ADComputer - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_potential_unconstrained_delegation_discovery.yml) | SigmaHQ/sigma | Script blocks that search for hosts with unconstrained delegation (experimental) |
| [Computer account manipulation for delegation (RBCD)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-computer%20account%20set%20for%20RBCD%20delegation.yaml) | mdecrevoisier/SIGMA-detection-rules | 5136 adds to the RBCD attribute on computers, with the SACL it needs (experimental) |
| [Suspicious computer account created by a computer account](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-computer%20account%20created%20by%20a%20computer%20account.yaml) | mdecrevoisier/SIGMA-detection-rules | 4741 where the creator is a computer account (experimental) |
| [Rubeus Kerberos constrained delegation abuse (S4U2Proxy)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-Kerberos%20constrained%20delegation%20abuse%20(S4U2Proxy).yaml) | mdecrevoisier/SIGMA-detection-rules | 4769 with an `@` in `TransmittedServices`, with placeholders for allowed accounts and DC addresses (experimental) |
| [Host set with unconstrained delegation](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-Host%20set%20with%20unconstrainted%20delegation.yaml) | mdecrevoisier/SIGMA-detection-rules | 4742 with `%%2093`, unconstrained delegation turned on (experimental) |
| [Privilege SeMachineAccountPrivilege abuse](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-privilege%20SeMachineAccountPrivilege%20abuse.yaml) | mdecrevoisier/SIGMA-detection-rules | 4673 for `SeMachineAccountPrivilege` by accounts other than SYSTEM and admins (experimental) |

## References

- [Microsoft: KrbRelayUp, detecting and preventing privilege escalation attacks](https://www.microsoft.com/en-us/security/blog/2022/05/25/detecting-and-preventing-privilege-escalation-attacks-leveraging-kerberos-relaying-krbrelayup/)
- [Dec0ne: KrbRelayUp](https://github.com/Dec0ne/KrbRelayUp)
- [tothi: Manual KrbRelayUp with RBCD](https://gist.github.com/tothi/bf6c59d6de5d0c9710f23dae5750c4b9)
- [SpecterOps: Rubeus s4u command](https://docs.specterops.io/ghostpack-docs/Rubeus-mdx/commands/delegation/s4u)
- [GuidePoint Security: Delegating Like a Boss, Abusing Kerberos Delegation in Active Directory](https://www.guidepointsecurity.com/blog/delegating-like-a-boss-abusing-kerberos-delegation-in-active-directory/)
- [Netwrix: Resource-based constrained delegation abuse](https://netwrix.com/en/resources/blog/resource-based-constrained-delegation-abuse/)
- [Elastic: Service Creation via Local Kerberos Authentication](https://github.com/elastic/detection-rules/blob/main/rules/windows/privilege_escalation_krbrelayup_service_creation.toml)
- [ATT&CK T1558: Steal or Forge Kerberos Tickets](https://attack.mitre.org/techniques/T1558/)
- [TrustedSec: A Hitch-hacker's Guide to DACL-Based Detections, Part 1A](https://trustedsec.com/blog/a-hitchhackers-guide-to-dacl-based-detections-part-1-a)
