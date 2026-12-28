# Domain controller events

> Exact triggers, audit settings and gaps for the Kerberos, NTLM, directory and certificate events that domain controllers and CAs write to the Security log.

Source: https://detection.studio/docs/sources/active-directory

Each domain controller logs only the requests it handled, so collect the Security log from all of them. The settings below are advanced audit subcategories, which [Windows audit policy](https://detection.studio/docs/coverage/telemetry#windows-audit-policy) shows how to turn on. That isn't enough for three of them. 4662 and 5136 also depend on audit entries stored on the directory objects themselves, and 4887 depends on a filter kept by the certification authority.

## 4662 directory object access

| Property | Detail |
| --- | --- |
| Written when | An account uses a right on an Active Directory object whose SACL audits that right for that account |
| Not written when | The object's SACL has no matching entry, even with the subcategory on |
| Written on | The domain controller that handled the operation |
| Setting | Audit "Directory Service Access" for success, plus an audit entry (SACL) on the object |
| Volume | High. One event per type of operation |

Microsoft's schema reference, which stops at Windows Server 2012, lists the audit entries a domain root gets by default. They cover permission, owner and property writes by `Everyone`, but extended rights only for Administrators and Domain Users. A [DCSync](https://detection.studio/docs/deeper/dcsync) run by a computer account outside both groups goes unlogged until you audit those rights for `Everyone`, and no default entry covers reads, so [AD FS key theft](https://detection.studio/docs/deeper/golden-saml) and [decoy objects](https://detection.studio/docs/deeper/honeytokens) each need their own.

`Properties` holds the access type and then the GUIDs of the right, attribute or class. `ObjectType` and `ObjectName` arrive as GUIDs in the raw event, so a distinguished name in a rule finds nothing.

Rules that read it: [DCSync](https://detection.studio/docs/deeper/dcsync), [Golden SAML](https://detection.studio/docs/deeper/golden-saml).

## 4738 user account changes

| Property | Detail |
| --- | --- |
| Written when | An attribute of a user account changes, in the domain or in a computer's local account database |
| Not written when | The change is one of those Microsoft says don't raise the event, or the target is a computer account (4742) |
| Written on | The domain controller for domain users, or the computer itself for local users |
| Setting | Audit "User Account Management" for success, on by default |
| Volume | Low |

The event names a fixed list of attributes and shows `-` for each one that didn't change. A change to anything outside that list, such as the account's permissions, still writes 4738 with every attribute at `-`. For those you need [5136](#5136-directory-object-changes), which names the attribute.

`UserAccountControl` lists only the flags that changed, as codes such as `%%2096` for "Don't Require Preauth" enabled. One edit can change several flags, so match it with `contains`. On local accounts most attribute fields are filled in whether or not they changed.

Rules that read it: [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting).

## 4741 computer accounts created

| Property | Detail |
| --- | --- |
| Written when | A new computer object is created in the domain, by a domain join, an admin tool or an attacker's script |
| Not written when | An existing computer account is changed (4742) or deleted (4743) |
| Written on | The domain controller that created the object |
| Setting | Audit "Computer Account Management" for success |
| Volume | Low |

`SubjectUserName` is the account that created the computer, which is the field [delegation abuse](https://detection.studio/docs/advanced/delegation-abuse) rules test. `TargetUserName` is the new account and ends in `$`.

`ServicePrincipalNames` helps in triage. Microsoft documents `HOST` and `RestrictedKrbHost` names for a newly joined workstation, and typically `-` for a computer object somebody created by hand. `PrimaryGroupId` is 515 for workstations and servers, and 516 or 521 means a new domain controller.

Rules that read it: [Kerberos delegation abuse](https://detection.studio/docs/advanced/delegation-abuse).

## 4768 ticket-granting tickets

| Property | Detail |
| --- | --- |
| Written when | A domain controller issues a Kerberos ticket-granting ticket, or refuses one for a reason other than failed pre-authentication |
| Not written when | The password is wrong (`0x18`) or the smart card data is unsupported (`0x10`), which write 4771 |
| Written on | The domain controller that answered |
| Setting | Audit "Kerberos Authentication Service" for success and failure |
| Volume | High |

Refusals share this event ID with issued tickets, so a rule for issued tickets needs `Status: '0x0'`. An unknown user name is `0x6`, and `0x12` is an account that is disabled, expired or locked out. In failure events `ServiceName` usually reads `krbtgt/REALM` instead of `krbtgt`, and `TicketEncryptionType` is `0xffffffff`.

`PreAuthType` is 2 for a password, 15 to 17 for a certificate and 0 for an account with pre-authentication turned off, the [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting) case. Domain controllers from Windows Server 2016 on, with the January 2025 update or later, add `AccountAvailableKeys`, `ClientAdvertizedEncryptionTypes` (Microsoft's spelling), `SessionKeyEncryptionType` and `PreAuthEncryptionType`.

Rules that read it: [AD CS certificate abuse](https://detection.studio/docs/deeper/adcs-abuse), [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting), [Honey credentials and canaries](https://detection.studio/docs/deeper/honeytokens).

## 4769 service tickets

| Property | Detail |
| --- | --- |
| Written when | A domain controller receives a request for a Kerberos service ticket, whether it grants or refuses it |
| Not written when | The client uses a ticket already in its cache, or signs in with NTLM |
| Written on | The domain controller that received the request |
| Setting | Audit "Kerberos Service Ticket Operations" for success and failure |
| Volume | The highest of the Kerberos events, at one per ticket request |

Refusals carry a `Status` other than `0x0`. `0x20` is an expired ticket and is routine noise. Requests for an unknown SPN are audited only if the domain controller's `KdcExtraLogLevel` registry value includes `0x1`, and encryption type errors only if it includes `0x10`. The default is `0x2`.

`TargetUserName` is the requester, as `user@REALM`, and `ServiceName` is the account that runs the service. `TransmittedServices` is filled in when constrained delegation was used. The same January 2025 update that extended [4768](#4768-ticket-granting-tickets) adds `ServiceAvailableKeys` and `SessionKeyEncryptionType`. A [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) rule should test `TicketEncryptionType`, because the session key can use a different cipher from the ticket. `AccountAvailableKeys` reads `N/A` here.

Rules that read it: [Honey credentials and canaries](https://detection.studio/docs/deeper/honeytokens), [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting), [Kerberos delegation abuse](https://detection.studio/docs/advanced/delegation-abuse).

## 4771 failed pre-authentication

| Property | Detail |
| --- | --- |
| Written when | A domain controller refuses a ticket-granting ticket because the client's proof of identity failed, such as a wrong or expired password |
| Not written when | The user name doesn't exist, or the account has pre-authentication turned off |
| Written on | The domain controller that answered |
| Setting | Audit "Kerberos Authentication Service" for failure |

`Status` `0x18` is a wrong password, `0x17` an expired one and `0x10` a smart card problem. An unknown name goes to [4768](#4768-ticket-granting-tickets) as `0x6`, so a [password spray](https://detection.studio/docs/deeper/spraying) over Kerberos splits across both events. Splunk's detections count wrong passwords in 4771 and invalid or disabled users in 4768.

A decoy account with pre-authentication turned off can't raise this event, however many passwords are tried. `IpAddress` is the client, often written as an IPv4 address with a `::ffff:` prefix, and the event has no workstation name.

Rules that read it: [Honey credentials and canaries](https://detection.studio/docs/deeper/honeytokens).

## 4776 NTLM validation

| Property | Detail |
| --- | --- |
| Written when | A computer checks an NTLM logon, successful or not, against an account it holds |
| Not written when | The logon uses Kerberos |
| Written on | A domain controller for domain accounts, or the computer itself for local accounts |
| Setting | Audit "Credential Validation" for success and failure |
| Volume | High on domain controllers, low elsewhere |

Domain controller logs show NTLM attempts against domain accounts only. Password guessing against a server's local Administrator appears in that server's own log, so collect 4776 there too.

`Workstation` is the source computer's name. The event has no IP address and doesn't name the server the user was connecting to. Pair it with 4624 or 4625 on that server when you need either. `Status` `0xC0000064` is an unknown user, `0xC000006A` a wrong password, `0xC0000072` a disabled account and `0xC0000234` a locked one.

Rules that read it: [Hallucination tells](https://detection.studio/docs/deeper/hallucinations).

## 4887 certificates issued

| Property | Detail |
| --- | --- |
| Written when | An AD CS certification authority approves a certificate request and issues the certificate |
| Not written when | The request is denied (4888) or left pending (4889), or either setting below is off |
| Written on | The CA server, which is often a member server |
| Setting | Audit "Certification Services" for success, plus the CA's audit filter with "Issue and manage certificate requests" (4) |
| Volume | Low to medium, following certificate enrollment |

The CA has its own filter, a bitmask in its registry where 127 selects every category. Set it with `certutil -setreg CA\AuditFilter 127` and restart the `CertSvc` service. With the subcategory on and the filter empty, the CA issues certificates and logs none of them.

`Requester` is the account that asked, and `Subject` is the name on the certificate. `Attributes` holds what the client sent beside the request, so a missing `SAN:` value there doesn't prove the certificate has no alternative name. [AD CS abuse](https://detection.studio/docs/deeper/adcs-abuse) covers that gap.

Rules that read it: [AD CS certificate abuse](https://detection.studio/docs/deeper/adcs-abuse).

## 5136 directory object changes

| Property | Detail |
| --- | --- |
| Written when | An attribute of an Active Directory object is written and the object's SACL audits writes to that attribute |
| Not written when | The object's SACL has no matching entry, the write fails, or the schema excludes the attribute from change auditing |
| Written on | The domain controller that handled the write |
| Setting | Audit "Directory Service Changes" for success, plus an audit entry (SACL) for property writes |
| Volume | High, depending on the audit entries |

In Microsoft's schema reference, the default entries cover writes to the domain root itself and to the Group Policy link attributes on OUs. The user, computer and group classes have none. Add entries for `Everyone` on the domain root that apply to those descendant objects, or [shadow credentials](https://detection.studio/docs/deeper/shadow-credentials) and delegation writes go unlogged.

Replacing a value typically writes two events with the same `OpCorrelationID`: `OperationType` `%%14675` with the old value and `%%14674` with the new one. Match `%%14674` to alert once per change. `ObjectDN` is a readable name here, unlike the GUID in 4662. An attribute whose `searchFlags` includes 256 is skipped on every object.

Rules that read it: [Kerberos delegation abuse](https://detection.studio/docs/advanced/delegation-abuse), [Shadow credentials](https://detection.studio/docs/deeper/shadow-credentials).

## References

- [Microsoft: Event 4768 and its result codes](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [Microsoft: Event 4771](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771)
- [Microsoft: Event 4776](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776)
- [Microsoft: Kerberos KDC registry keys, including KdcExtraLogLevel](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/kerberos-protocol-registry-kdc-configuration-keys)
- [Microsoft: Detect and remediate RC4 in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [Microsoft: AD DS auditing, SACLs and searchFlags](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc731607(v=ws.10))
- [Microsoft: Domain-DNS class and its default security descriptor](https://learn.microsoft.com/en-us/windows/win32/adschema/c-domaindns)
- [Microsoft: Certification authority audit filter](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786422(v=ws.11))
