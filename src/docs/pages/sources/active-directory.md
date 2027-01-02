---
icon: windows
title: Domain controller logging
description: Set up domain controllers and certificate authorities so DCSync, Kerberoasting and directory changes reach your SIEM, with a check for each setting.
---

Even after you've set up [Windows logging](/docs/sources/windows), a domain controller can still miss the events you need to detect [DCSync](/docs/deeper/dcsync). Some of those events depend on settings outside the audit policy. Missing settings raise no warning.

## Finding what is missing

Use Microsoft's Defender for Identity PowerShell module to compare your domain settings with those its sensor needs. The report checks the audit policy and NTLM auditing along with the settings below. Those checks are useful whichever SIEM you use.

```powershell [Report on the domain's audit settings]
Install-Module DefenderForIdentity
New-MDIConfigurationReport -Path "C:\Reports" -Mode Domain -OpenHtmlReport
Test-MDIConfiguration -Mode Domain -Configuration DomainObjectAuditing
```

```powershell [Domain controllers that should be sending]
Get-ADDomainController -Filter * | Select-Object HostName, Site, OperatingSystem
```

A domain controller only logs the requests it handles. If a new one starts taking requests before someone adds it to a deployment group, your SIEM can lose part of the picture while the other controllers keep reporting as usual.

Assign the agent and audit policy to the Domain Controllers OU so that promoting a DC brings both. Each month, compare the list below with the controllers you can see in the SIEM. On busy machines, check how quickly the Security log fills and [size it](/docs/sources/windows#log-size-and-overwriting) to hold 72 hours.

## Audit subcategories

| Events | Subcategory | Rules that depend on it |
| --- | --- | --- |
| 4768, 4771 | Kerberos Authentication Service, success and failure | [AS-REP roasting](/docs/deeper/asrep-roasting), [spraying](/docs/deeper/spraying) |
| 4769 | Kerberos Service Ticket Operations, success and failure | [Kerberoasting](/docs/deeper/kerberoasting) |
| 4776 | Credential Validation, success and failure | NTLM guessing |
| 4662 | Directory Service Access, plus an audit entry | [DCSync](/docs/deeper/dcsync), [decoy objects](/docs/deeper/honeytokens) |
| 5136 | Directory Service Changes, plus an audit entry | [Shadow credentials](/docs/deeper/shadow-credentials) |
| 4738, 4741 | User and Computer Account Management | Account changes and new computers |
| 4887 | Certification Services, plus the CA filter | [AD CS abuse](/docs/deeper/adcs-abuse) |

> [!TIP] Common gaps on domain controllers
> - Spraying shows up as 4771 for Kerberos and 4776 for NTLM. Collecting only 4625 misses most of it.
> - A 4776 for a local account is written on the server that holds the account, so the DCs won't have it.
> - Requests for an unknown service name are missing from 4769 until `KdcExtraLogLevel` includes `0x1`, and encryption type errors until it includes `0x10`.
> - The encryption fields that help you retire RC4 need the January 2025 update on Windows Server 2016 or later.
> - Your SIEM may drop 4662 and 5145 to save volume. Check the agent's filters before you write a rule on either.

## Audit entries on objects

Events 4662 and 5136 are written only when the object's system access control list (SACL) asks for them. The default entries on the domain root cover extended rights for Administrators and Domain Users alone, so a DCSync run by a computer account goes unlogged. The user, computer and group classes have none, so a write to `msDS-KeyCredentialLink` goes unlogged too.

Audit entries on the domain root fix both. Add entries for `Everyone` that apply to descendant users, computers and groups. Then check that the inherited entries show up on a test user in each OU, since an OU with inheritance turned off won't receive the audit entries you set at the root. Microsoft's [domain object auditing steps](https://learn.microsoft.com/en-us/defender-for-identity/configure-windows-event-collection) list the exact permissions to tick, and `Set-MDIConfiguration` applies them.

> [!WARNING] Audit reads on single objects
> Auditing reads on the domain root floods the Security log and shortens the hours it holds. Put read auditing on single objects such as a [decoy account](/docs/deeper/honeytokens) or the [AD FS key container](/docs/deeper/golden-saml).

## Certificate authority filter

A certificate authority (CA) logs nothing about certificates until its own filter is set, even with the "Certification Services" subcategory on. The CA stores the filter as a bitmask in its registry, and 127 selects every category of certificate event. Subordinate CAs need it too.

```powershell [Run on each CA]
certutil -setreg CA\AuditFilter 127
Restart-Service CertSvc
certutil -getreg CA\AuditFilter
```

If the CA runs on a separate server, a deployment aimed at domain controllers can leave it out. Once you've checked the agent and audit settings there, request a certificate. If the CA issues it, look for event 4887 there.

## Proving the setup

To check the whole route, trigger an example of each kind using a test account authorised for that action and search for it in the SIEM. If a result is missing, use the corresponding setting below as a starting point and check the original log before changing the policy.

| Action | Event | If it is missing |
| --- | --- | --- |
| Type a wrong password at a domain logon | 4771 on a DC | Kerberos failure auditing, or a DC that isn't collected |
| Run `klist get cifs/fs01.contoso.com` | 4769 on a DC | Kerberos Service Ticket Operations |
| Edit the description of a test user | 5136 on a DC | The audit entry on user objects |
| Request a certificate | 4887 on the CA | The CA filter, or the service wasn't restarted |

Repeat it in each site. `nltest /dsgetdc:contoso.com /site:London` shows which DC answers there, and one that isn't collected hides the requests it handled.

## References

- [Microsoft: Configure Windows event auditing for Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/configure-windows-event-collection)
- [Microsoft: Test-MDIConfiguration](https://learn.microsoft.com/en-us/powershell/module/defenderforidentity/test-mdiconfiguration)
- [Microsoft: Audit policy recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)
- [Microsoft: AD DS auditing, SACLs and searchFlags](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc731607(v=ws.10))
- [Microsoft: Domain-DNS class and its default security descriptor](https://learn.microsoft.com/en-us/windows/win32/adschema/c-domaindns)
- [Microsoft: Certification authority audit filter](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786422(v=ws.11))
- [Microsoft: Kerberos KDC registry keys, including KdcExtraLogLevel](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/kerberos-protocol-registry-kdc-configuration-keys)
- [Microsoft: Detect and remediate RC4 in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
