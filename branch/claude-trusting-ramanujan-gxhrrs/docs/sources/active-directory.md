# Domain controller logging

> Set up domain controllers and certificate authorities so DCSync, Kerberoasting and directory changes reach your SIEM, with a check for each setting.

Source: https://detection.studio/docs/sources/active-directory

Set up [Windows logging](https://detection.studio/docs/sources/windows) first. Domain controllers then need settings that sit outside the audit policy, because two of their most useful events depend on audit entries stored in the directory itself, and a certificate authority (CA) keeps a filter of its own. Miss those and the DC still looks audited. A [DCSync](https://detection.studio/docs/deeper/dcsync) run by a computer account leaves no event.

> [!TIP] Do this first
> 1. Compare the list of domain controllers in Active Directory with the hosts sending Security events. Each DC logs only the requests it handled.
> 2. Run Microsoft's configuration report, below, to find missing policies and audit entries.
> 3. Add the [object audit entries](#audit-entries-on-objects).
> 4. Set the [CA audit filter](#certificate-authority-filter) and restart the service.
> 5. Raise the Security log to hold 72 hours. DCs fill it faster than other servers.

## Finding what is missing

Microsoft's Defender for Identity PowerShell module compares a domain with the settings its sensor needs. They suit any SIEM. The report covers the audit policy, the object entries, the CA filter and NTLM auditing, which are the four places where a domain controller's logging usually falls short.

```powershell [Report on the domain's audit settings]
Install-Module DefenderForIdentity
New-MDIConfigurationReport -Path "C:\Reports" -Mode Domain -OpenHtmlReport
Test-MDIConfiguration -Mode Domain -Configuration DomainObjectAuditing
```

```powershell [Domain controllers that should be sending]
Get-ADDomainController -Filter * | Select-Object HostName, Site, OperatingSystem
```

A new DC is easy to miss when someone has to add it to a deployment group by hand. Assign the agent and the audit policy to the Domain Controllers OU so a promotion brings both. Then compare this list with your SIEM each month.

## Audit subcategories

| Events | Subcategory | Rules that depend on it |
| --- | --- | --- |
| 4768, 4771 | Kerberos Authentication Service, success and failure | [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting), [spraying](https://detection.studio/docs/deeper/spraying) |
| 4769 | Kerberos Service Ticket Operations, success and failure | [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) |
| 4776 | Credential Validation, success and failure | NTLM guessing |
| 4662 | Directory Service Access, plus an audit entry | [DCSync](https://detection.studio/docs/deeper/dcsync), [decoy objects](https://detection.studio/docs/deeper/honeytokens) |
| 5136 | Directory Service Changes, plus an audit entry | [Shadow credentials](https://detection.studio/docs/deeper/shadow-credentials) |
| 4738, 4741 | User and Computer Account Management | Account changes and new computers |
| 4887 | Certification Services, plus the CA filter | [AD CS abuse](https://detection.studio/docs/deeper/adcs-abuse) |

> [!TIP] Common gaps on domain controllers
> - Spraying shows up as 4771 for Kerberos and 4776 for NTLM. Collecting only 4625 misses most of it.
> - A 4776 for a local account is written on the server that holds the account, so the DCs won't have it.
> - Requests for an unknown service name are missing from 4769 until `KdcExtraLogLevel` includes `0x1`, and encryption type errors until it includes `0x10`.
> - The encryption fields that help you retire RC4 need the January 2025 update on Windows Server 2016 or later.
> - Your SIEM may drop 4662 and 5145 to save volume. Check the agent's filters before you write a rule on either.

## Audit entries on objects

Events 4662 and 5136 are written only when the object's system access control list (SACL) asks for them. The default entries on the domain root cover extended rights for Administrators and Domain Users alone, so a DCSync run by a computer account goes unlogged. The user, computer and group classes have none, so a write to `msDS-KeyCredentialLink` goes unlogged too.

Add entries for `Everyone` on the domain root that apply to descendant users, computers and groups. Microsoft's [domain object auditing steps](https://learn.microsoft.com/en-us/defender-for-identity/configure-windows-event-collection) list the exact permissions to tick, and `Set-MDIConfiguration` applies them.

> [!WARNING] Audit reads on single objects
> Auditing reads on the domain root floods the Security log and shortens the hours it holds. Put read auditing on single objects such as a [decoy account](https://detection.studio/docs/deeper/honeytokens) or the [AD FS key container](https://detection.studio/docs/deeper/golden-saml).

## Certificate authority filter

A CA logs nothing about certificates until its own filter is set, even with the "Certification Services" subcategory on. The filter is a bitmask, and 127 selects every category.

```powershell [Run on each CA]
certutil -setreg CA\AuditFilter 127
Restart-Service CertSvc
certutil -getreg CA\AuditFilter
```

Agent deployments scoped to domain controllers miss CAs that run on their own server. Request a test certificate afterwards and look for event 4887 from that CA in your SIEM.

## Proving the setup

Trigger one event of each kind from a test account, then search for it in the SIEM rather than on the domain controller. An empty result names the setting to fix.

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
