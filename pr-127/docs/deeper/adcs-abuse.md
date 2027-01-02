# AD CS certificate abuse

> Catch certificates requested in another account's name and the Kerberos logons that use them.

Source: https://detection.studio/docs/deeper/adcs-abuse

> [!TIP] Page summary
> - Turn on CA auditing with `certutil -setreg CA\AuditFilter 127` and the "Certification Services" audit subcategory, then restart `CertSvc`. Without both, events 4886 and 4887 don't exist.
> - Alert on event 4768 with `PreAuthType` 16 on your domain controllers. It covers the Kerberos route whichever template or relay produced the certificate. LDAP logons with a certificate need [their own hunt](#hunting-tips-for-ad-cs).
> - Allow your smart card CA by name in a [filter file](https://detection.studio/docs/filtering), and keep a cheap 4887 rule on `SAN:` request attributes for Certipy.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4887, on the CA](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services) | An AD CS certification authority approves a certificate request and issues the certificate | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Certification Services" for success, plus [`CA\AuditFilter`](https://detection.studio/docs/sources/active-directory#certificate-authority-filter) |
| [Security 4768, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) | A domain controller issues a Kerberos ticket-granting ticket, or refuses one for a reason other than failed pre-authentication | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Authentication Service" for success |

## Certificates as credentials

If you suspect an account has been compromised, check which certificates still let someone sign in as that user. Domain controllers accept certificates from Active Directory Certificate Services (AD CS) for Kerberos logon through PKINIT. SpecterOps' [Certified Pre-Owned](https://specterops.io/research/certified-pre-owned/) research named the ways this breaks ESC1 to ESC8. The two below start from an ordinary domain account or from the network alone.

| Path | Attacker move | Result |
| --- | --- | --- |
| ESC1 | Enrols in a template that lets the requester supply the subject, and names a domain admin in the subject alternative name (SAN) | A certificate that logs on as that admin |
| ESC8 | Coerces a domain controller to authenticate (PetitPotam), relays the NTLM logon to `/certsrv/` web enrollment and requests a `DomainController` certificate | A certificate that logs on as the domain controller, then [DCSync](https://detection.studio/docs/deeper/dcsync) |

ESC1 needs a template with `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, an authentication EKU, no manager approval and enrolment rights for low-privileged users, per [PSPKIAudit](https://github.com/GhostPack/PSPKIAudit). ESC8 needs only the web enrollment role with NTLM authentication turned on.

In both cases the certificate stays valid after the victim's password changes. That gives the intruder a way back in after gaining privileges.

<Screenshot src="https://detection.studio/images/docs/adcs-abuse/template-properties.png" alt="Two Properties dialogs for a certificate template called VPN User. The Subject Name tab has Supply in the request selected, and the Security tab allows Enroll for Domain Users" caption="Two settings on one template make ESC1. Supply in the request (1) sets the enrollee-supplies-subject flag, so the requester types the name on the certificate. Enroll for Domain Users (2) lets any account do it. The Extensions tab, not shown, holds the authentication EKU." />

LockFile ransomware operators ran the ESC8 chain in a real intrusion, which Symantec reported in August 2021. They got in through Exchange, then used PetitPotam to take over domain controllers.

## Events on the CA and DCs

Your SIEM needs logs from two servers. The CA records the request, and any domain controller records the logon that follows.

| Event | Logged on | Fields to read |
| --- | --- | --- |
| 4886, request received | CA | `RequestId`, `Requester`, `Attributes` |
| 4887, certificate issued | CA | `RequestId`, `Requester`, `Attributes`, `Subject`, `SubjectKeyIdentifier` |
| 4898 and 4899, template loaded or changed | CA | `TemplateContent`, `NewTemplateContent` |
| 4768, TGT requested | Domain controller | `TargetUserName`, `IpAddress`, `PreAuthType`, `CertIssuerName`, `CertThumbprint` |

Check that the CA's Security log reaches the SIEM before you write these rules. Many estates forward domain controller logs and forget the CA as "only" a member server. Treat it as tier 0 in your [log source](https://detection.studio/docs/coverage/telemetry) inventory.

## Common rule failures

Event 4887 in the CA's own log is the obvious place to look, as it records each issued certificate with the `Requester` and the request `Attributes`. The rule below follows [Splunk's ESC1 analytic](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_steal_authentication_certificates___esc1_abuse.yml) by searching `Attributes` for a SAN.

```sigma live exercise focus="6-9"
title: Certificate issued with a requested SAN
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4887
    Attributes|contains: 'SAN:'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Certipy requests an ESC1 certificate for administrator", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4611", "Requester": "CONTOSO\\jdoe", "Attributes": "CertificateTemplate:VPNUser\nSAN:upn=administrator@contoso.com", "Subject": "CN=jdoe"},
  {"_expect": true, "_note": "Certify requests an ESC1 certificate with /altname, which puts the SAN in the CSR extension", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4612", "Requester": "CONTOSO\\jdoe", "Attributes": "", "Subject": "CN=jdoe, CN=Users, DC=contoso, DC=com"},
  {"_expect": true, "_note": "Certipy relays DC01's NTLM logon to web enrollment and requests a DomainController certificate", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4613", "Requester": "CONTOSO\\DC01$", "Attributes": "CertificateTemplate:DomainController", "Subject": "CN=DC01.contoso.com"},
  {"_expect": false, "_note": "An admin requests a web server certificate with certreq -attrib", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4614", "Requester": "CONTOSO\\adm_web", "Attributes": "CertificateTemplate:WebServer\nSAN:dns=intranet.contoso.com", "Subject": "CN=intranet.contoso.com"}
]
```

The rule catches Certipy, misses Certify and the relay, and pages you for the web team's certificate. Certipy writes the SAN as a `SAN:upn=` request attribute as well as in the CSR (its `create_csr_attributes` function does this). Certify puts the SAN only in the CSR's extension. [PSPKIAudit's triage output](https://github.com/GhostPack/PSPKIAudit#triaging-existing-issued-certificate-requests) shows that difference as `SubjectAltNamesExtension` against `SubjectAltNamesAttrib`. The relayed request has no SAN at all. The attacker is borrowing the domain controller's own identity. Before reading on, try to find one event that the Certipy, Certify and relay attacks all produce, on a server other than the CA.

## How to fix it

> [!SUCCESS]- Show the answer
> Watch the logon instead. Some CAs leave a CSR extension SAN out of event 4887, and others write it to a `SubjectAlternativeName` field, so look for that field in your own 4887 events. Certipy, Certify and the relay all lead to a certificate that gets traded for a ticket. The domain controller logs that as event 4768 with `PreAuthType` 16 (PKINIT). SigmaHQ's [PetitPotam Suspicious Kerberos TGT Request](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_susp_tgt_request.yml) does this for machine accounts only. You'll want users too, as ESC1 targets `administrator`.

```sigma live focus="7-13"
title: Kerberos TGT requested with a certificate
id: 7d3f9b62-4c1e-4a8d-9e57-2b6a0c8f1d34
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
    PreAuthType: '16'
  filter_main_local:
    IpAddress: '::1'
  condition: selection and not filter_main_local
level: high
```
```json events
[
  {"_expect": true, "_note": "The attacker trades the ESC1 certificate for a TGT as administrator", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "administrator", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::ffff:192.0.2.15", "CertIssuerName": "contoso-CA01-CA", "CertSerialNumber": "55000011fb021b79cf7276c2de0000000011fb", "CertThumbprint": "a3c1e5f7b9d24680a1b3c5d7e9f0a2b4c6d8e0f1"},
  {"_expect": true, "_note": "The attacker uses the relayed DomainController certificate as DC01$ from a workstation", "EventID": 4768, "Computer": "dc02.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::ffff:192.0.2.15", "CertIssuerName": "contoso-CA01-CA", "CertSerialNumber": "55000011fc11aa22bb33cc44dd0000000011fc", "CertThumbprint": "b4d2f6a8c0e35791b2c4d6e8f0a1b3c5d7e9f2a3"},
  {"_expect": false, "_note": "A tier 0 admin signs in with a smart card issued by the smart card CA", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "adm_jsmith", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::ffff:198.51.100.20", "CertIssuerName": "contoso-SCARD-CA", "CertSerialNumber": "2b000000a1b2c3d4e5f60718000000000a1", "CertThumbprint": "c5e3a7b9d1f46802c3d5e7f9a1b2c4d6e8f0a3b4"},
  {"_expect": false, "_note": "DC01 requests its own ticket locally", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::1", "CertIssuerName": "contoso-CA01-CA", "CertSerialNumber": "55000000aa11bb22cc33dd440000000000aa", "CertThumbprint": "d6f4b8c0e2a57913d4e6f8a0b2c3d5e7f9a1b4c5"},
  {"_expect": false, "_note": "A normal password logon", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "jdoe", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "2", "IpAddress": "::ffff:198.51.100.31", "CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": ""}
]
```
```yaml filter focus="8-10"
title: Smart card logons from the smart card CA
logsource:
  product: windows
  service: security
filter:
  rules:
    - 7d3f9b62-4c1e-4a8d-9e57-2b6a0c8f1d34 # Kerberos TGT requested with a certificate
  smartcard_ca:
    CertIssuerName: 'contoso-SCARD-CA'
  condition: not smartcard_ca
```

Allow by issuing CA rather than by account. The whole attack is a certificate that names an account you trust. That only works when your smart card CA publishes no template an attacker can enrol in, so run `certipy find -vulnerable` against it first. If your smart cards come from the same CA as your other templates, move them to a dedicated issuing CA before you tune this rule. Windows Hello for Business also signs in through PKINIT. Read a week of these events before you turn the rule on.

## Hunting tips for AD CS

Start with CA auditing, the cheapest of these checks, then work down the list.

- Group Policy alone doesn't turn on 4886 and 4887, as SigmaHQ's [Certighost rule](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2026/Exploits/CVE-2026-54121/win_security_adcs_certighost_cert_issued_via_chase.yml) spells out. Both appear once `CA\AuditFilter` is set on the CA and this subcategory is on:
  ```batch
  auditpol /set /subcategory:"Certification Services" /success:enable
  ```
- PSPKIAudit's `Get-CertRequest -HasSAN` pulls every issued request with a SAN and shows `RequesterProcessName`, which reads `Certify.exe` in its own example. Run it on a schedule and diff the output.
- Certipy's web request posts to `/certsrv/certfnsh.asp`. A `POST` there whose `cs-username` ends in `$` is a machine account requesting a certificate through a browser page, which is rare outside a relay.
- An NTLM network logon (event 4624, logon type 3) for a domain controller's machine account on the CA, from an address that isn't that domain controller, is the relay itself.
- [PassTheCert](https://github.com/AlmondOffSec/PassTheCert) skips Kerberos and signs in to LDAP over TLS with the certificate, so no 4768 follows. Look for event 4624 on domain controllers with `LogonProcessName` `Schannel`, and check each account and address against your known certificate users.
- PetitPotam reaches the domain controller over the `lsarpc` pipe, and SigmaHQ has rules for it on event 5145 and in Zeek DCE/RPC logs (listed below).
- Events 4898 and 4899 carry the template content, and a template that gains `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` with a client authentication EKU has just become ESC1.
- Since KB5014754, domain controllers log `Kdcsvc` events in the System log when a certificate has no strong mapping (39) or carries a SID for a different account (41), per Microsoft's KB.

- [Pass the hash](https://detection.studio/docs/deeper/pass-the-hash): The same NTLM logon fields, for a stolen hash.

> [!WARNING] Revoke the certificate
> A password reset doesn't stop a stolen certificate. Revoke it by `RequestId` on the CA.

## Prevention and testing

Remove "Supply in the request" from every template that allows client authentication, or turn on manager approval for it, which closes ESC1. For ESC8, Microsoft's KB5005413 asks you to turn on Extended Protection for Authentication and require HTTPS on web enrollment, or remove the role.

The Atomic Red Team test for T1649 exports certificates from the local store without contacting the CA, so neither rule sees it. Log on with a certificate instead. [Certipy](https://github.com/ly4k/Certipy) requests one for a test account from the built-in `User` template and trades it for a ticket. That abuses nothing and leaves the same 4768.

```bash
certipy req -u certtest@contoso.com -p "$PASSWORD" -dc-ip 192.0.2.5 \
  -target ca01.contoso.com -ca contoso-CA01-CA -template User -out certtest
certipy auth -pfx certtest.pfx -dc-ip 192.0.2.5
```

The fixed rule should alert on `certtest`. Revoke the certificate afterwards.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [PetitPotam Suspicious Kerberos TGT Request](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_susp_tgt_request.yml) | SigmaHQ/sigma | 4768 with a certificate for machine accounts, the ESC8 payoff |
| [HackTool - Certify Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_certify.yml) | SigmaHQ/sigma | Certify by PE metadata, or `request` with `/altname:` and `/template:` |
| [HackTool - Certipy Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_certipy.yml) | SigmaHQ/sigma | Certipy on Windows by PE metadata or `req`, `auth` and `relay` arguments |
| [ADCS Certificate Template Configuration Vulnerability with Risky EKU](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_adcs_certificate_template_configuration_vulnerability_eku.yml) | SigmaHQ/sigma | 4898 and 4899 for templates with enrollee-supplied subjects and an authentication EKU |
| [Possible PetitPotam Coerce Authentication Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_network_share.yml) | SigmaHQ/sigma | 5145 for anonymous `lsarpc` access, the coercion step of ESC8 |
| [Potential PetitPotam Attack Via EFS RPC Calls](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_dce_rpc_potential_petit_potam_efs_rpc_call.yml) | SigmaHQ/sigma | The same coercion seen in Zeek `dce_rpc` logs |
| [HackTool - ADCSPwn Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_adcspwn.yml) | SigmaHQ/sigma | ADCSPwn, which coerces and relays to web enrollment in one tool |
| [ADCS - Certighost Certificate Issued via CDC Chase](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2026/Exploits/CVE-2026-54121/win_security_adcs_certighost_cert_issued_via_chase.yml) | SigmaHQ/sigma | Experimental, 4887 with `cdc:` or `rmd:` attributes for CVE-2026-54121, and the clearest notes on CA audit setup |

## References

- [SpecterOps: Certified Pre-Owned](https://specterops.io/research/certified-pre-owned/)
- [GhostPack: PSPKIAudit](https://github.com/GhostPack/PSPKIAudit)
- [ly4k: Certipy](https://github.com/ly4k/Certipy)
- [Splunk: Windows Steal Authentication Certificates, ESC1 Abuse](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_steal_authentication_certificates___esc1_abuse.yml)
- [Symantec: LockFile ransomware uses PetitPotam to compromise domain controllers](https://www.security.com/threat-intelligence/lockfile-ransomware-new-petitpotam-windows)
- [Microsoft: KB5005413, mitigating NTLM relay attacks on AD CS](https://support.microsoft.com/help/5005413)
- [Microsoft: KB5014754, certificate-based authentication changes on domain controllers](https://support.microsoft.com/help/5014754)
- [ATT&CK T1649: Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649/)
- [Black Hills Information Security: Detecting ADCS Privilege Escalation](https://www.blackhillsinfosec.com/detecting-adcs-privilege-escalation/)
