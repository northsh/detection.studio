# Golden SAML

> Catch theft of the AD FS token-signing key and the trust changes and sign-ins that follow it.

Source: https://detection.studio/docs/deeper/golden-saml

> [!TIP] Page summary
> - Put an audit ACE on the AD FS DKM container, then alert on event 4662 reads of `thumbnailPhoto` on its contact objects by any account other than your AD FS service account.
> - Alert on the Entra audit activities `Set federation settings on domain` and `Set domain authentication`.
> - Turn on AD FS auditing so events 1200 and 1202 exist, then hunt for federated sign-ins that have no matching issuance on your AD FS farm.
> - Watch the AD FS database pipe `\MICROSOFT##WID\tsql\query` and HTTP POSTs to `/adfs/services/policystoretransfer` from hosts outside the farm.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4662, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662) | An account uses a right on an Active Directory object whose SACL audits that right for that account | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Directory Service Access" for success, plus [an auditing entry](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) on the object |
| [Entra ID audit log](https://detection.studio/docs/sources/entra-id#audit-log-triggers) | A user, admin or app changes a directory object such as an account, role, app, policy or domain, or tries to | [A diagnostic setting](https://detection.studio/docs/sources/entra-id#collecting-the-entra-id-logs) with `AuditLogs` |

## Forged tokens from AD FS

A federated app can accept a valid signature even when your AD FS farm has no record of issuing the token. The farm uses the same certificate to sign every SAML token it sends to Microsoft 365 and other federated apps. If someone steals that token-signing certificate, they can issue tokens on their own laptop for any user, with any claims and lifetime.

The forged token passes signature checks, skips the user's password and MFA prompt, and doesn't touch your AD FS servers again. CyberArk named this Golden SAML, and AADInternals and ADFSDump turned it into a couple of commands.

Look for evidence of two reads, one for the encrypted certificate and another for the Distributed Key Management (DKM) secret. The certificate sits encrypted in the AD FS configuration database. Mandiant explains that the symmetric key that decrypts it is derived from DKM, stored in an Active Directory container that the AD FS service account can read.

> [!FIELD] Mandiant, 2021
> UNC2452, the SolarWinds intruders, stole the AD FS token-signing certificate to forge tokens for arbitrary users without their password or MFA. It was the first of five techniques Mandiant saw them use to move from on-premises networks into Microsoft 365. Another was adding a federated identity provider the attacker controls to Azure AD, which gives the same power without touching AD FS at all. Microsoft later found NOBELIUM's FoggyWeb backdoor on AD FS servers, serving the decrypted token-signing certificate to anyone who requested a fake image URL.

## Common rule failures

The DKM secret is stored in the `thumbnailPhoto` attribute of a contact object under `CN=ADFS,CN=Microsoft,CN=Program Data` in your domain.

<Screenshot src="https://detection.studio/images/docs/golden-saml/dkm-container.png" alt="ADSI Edit open on the ADFS container under Program Data, listing two contact objects, above the Attribute Editor of one of them with a binary thumbnailPhoto value" caption="The ADFS container (1) holds a container named with a GUID, and the contacts are inside it. The one that isn't CryptoPolicy (2) keeps the secret as raw bytes in thumbnailPhoto (3), an attribute meant for a contact's picture." />

A domain controller logs reads of the secret as event 4662 only when both requirements below are in place. A new AD FS farm doesn't add the audit ACE.

| Requirement | Where |
| --- | --- |
| Audit ACE for Read Property on the DKM container and its child contact objects | ACL editor on the container, in ADSI Edit |
| `auditpol /set /subcategory:"Directory Service Access" /success:enable` | Domain controller audit policy |

The rule below is a common first draft for catching any read of that container. It misses the theft even though it runs and converts.

```sigma live exercise focus="6-9"
title: AD FS DKM container read
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    ObjectName|contains: 'CN=ADFS,CN=Microsoft,CN=Program Data'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker running ADFSDump as adm_jdoe reads the DKM secret", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "The AD FS service account reads the DKM secret to decrypt its certificate", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "gmsa-adfs$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "Outlook reads a user's photo from a user object", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "jsmith", "SubjectDomainName": "CONTOSO", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "ObjectName": "%{9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {bf967aba-0de6-11d0-a285-00aa003049e2}"}
]
```

Nothing alerts, not even ADFSDump. Before reading on, try to work out what the domain controller writes in `ObjectName` for a directory object, and which other fields in the events tell the DKM contact apart from a user's photo.

## How to fix it

> [!SUCCESS]- Show the answer
> Event 4662 records a directory object by its GUID, as `%{3f6b...}`, so a distinguished name in `ObjectName` won't match. The GUID of your DKM contact is unique to your domain. That makes it a poor thing to ship in a shared rule. Microsoft's Sentinel rule pins two schema GUIDs instead, which are the same in every forest: the contact class `5cb41ed0-0e4c-11d0-a286-00aa003049e2` in `ObjectType` and the `thumbnailPhoto` attribute `8d3bca50-1d7e-11d0-a081-00aa006c33ed` in `Properties`. The class pin keeps photo reads on user objects out.
>
> Your AD FS service account reads the same attribute to decrypt its certificate. Allow it by exact name in a [filter file](https://detection.studio/docs/filtering). Don't exclude every account that ends in `$`. Your AD FS service most likely runs as a group managed service account. A computer account that an attacker controls ends in `$` too. The [DCSync page](https://detection.studio/docs/deeper/dcsync) makes the same case for replication rights.

```sigma live focus="7-11"
title: AD FS DKM secret read
id: 6c1f0a3e-8b2d-4f5e-9a7c-2d4b6e8f0a13
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    ObjectServer: DS
    ObjectType|contains: '5cb41ed0-0e4c-11d0-a286-00aa003049e2'
    Properties|contains: '8d3bca50-1d7e-11d0-a081-00aa006c33ed'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker running ADFSDump as adm_jdoe reads the DKM secret", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "The AD FS service account reads the DKM secret to decrypt its certificate", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "gmsa-adfs$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "Outlook reads a user's photo from a user object", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "jsmith", "SubjectDomainName": "CONTOSO", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "ObjectName": "%{9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {bf967aba-0de6-11d0-a285-00aa003049e2}"},
  {"_expect": true, "_note": "An attacker reads the DKM secret with a computer account they control", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "WKS042$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"}
]
```
```yaml filter focus="8-10"
title: AD FS service account reads the DKM secret
logsource:
  product: windows
  service: security
filter:
  rules:
    - 6c1f0a3e-8b2d-4f5e-9a7c-2d4b6e8f0a13 # AD FS DKM secret read
  adfs_service:
    SubjectUserName: gmsa-adfs$
  condition: not adfs_service
```

Review the DKM container's ACL after any alert, and track it in the same [CI job](https://detection.studio/docs/detection-as-code/deployment) that ships the filter. Mandiant points out that an attacker with control of the AD FS configuration can add an ACE for a group such as Domain Users.

> [!WARNING] Auditing the container is the work
> Without the audit ACE this rule converts, deploys and stays green forever. After you add the ACE, [read the secret yourself](#prevention-and-testing) and confirm the 4662 reaches your SIEM.

## Hunting tips

**Federation trust changes.** An attacker with Global Administrator rights can skip AD FS and add their own federated domain, the "Azure AD backdoor" in Mandiant's list. Microsoft recommends alerting on two Entra audit activities. The rule below covers both. It reads the same `auditlogs` source as the [OAuth consent](https://detection.studio/docs/deeper/oauth-consent) rules, so ship them together.

```sigma live focus="6-10"
title: Entra domain federation changed
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    ActivityDisplayName:
      - Set federation settings on domain
      - Set domain authentication
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker converts a verified domain to federated with their own IdP", "ActivityDisplayName": "Set domain authentication", "OperationName": "Set domain authentication", "Result": "success", "InitiatedBy": "adm_jdoe@contoso.com", "TargetResources": "contoso-partner.example.com"},
  {"_expect": true, "_note": "An attacker swaps the signing certificate on an existing federation", "ActivityDisplayName": "Set federation settings on domain", "OperationName": "Set federation settings on domain", "Result": "success", "InitiatedBy": "adm_jdoe@contoso.com", "TargetResources": "contoso.com"},
  {"_expect": false, "_note": "An admin adds an unverified domain", "ActivityDisplayName": "Add unverified domain", "OperationName": "Add unverified domain", "Result": "success", "InitiatedBy": "adm_jsmith@contoso.com", "TargetResources": "example.com"}
]
```

**Sign-ins with no issuance.** A forged token doesn't pass through AD FS, so Entra sees a federated sign-in that has no event 1202 (fresh credential validation) or 1200 (token issued) on your farm around the same time. MITRE's analytic for T1606.002 suggests this correlation, along with tokens whose lifetime, issuer or claims differ from your baseline. These events need extra setup on every AD FS server: the `Generate security audits` right for the AD FS service account, success and failure audits ticked in the Federation Service properties, and this audit subcategory:

```batch
auditpol /set /subcategory:"Application Generated" /success:enable /failure:enable
```

`Set-AdfsProperties -AuditLevel` defaults to Basic, which still logs 1200 and 1202. Write this hunt as a SIEM join on user and a 10-minute window, as Sigma correlations can't express "absent".

**Other ways to the certificate.** The DKM read is one half of the theft. Watch the five routes to the certificate below as well.

| Path to the certificate | Evidence | Extra logging needed |
| --- | --- | --- |
| Read the Windows Internal Database on an AD FS server | Sysmon event 18 on pipe `\MICROSOFT##WID\tsql\query` from an unexpected process | Sysmon pipe events (see [named pipes](https://detection.studio/docs/deeper/named-pipes)) |
| Replicate the config with the Policy Store Transfer Service | HTTP POST to `/adfs/services/policystoretransfer` from a host outside the farm | Network logs. Mandiant notes AD FS writes no event for replication |
| Export the private key from the certificate store | CAPI2 event 70, "Acquire Certificate Private Key" | The `Microsoft-Windows-CAPI2/Operational` log, off by default |
| Run AADInternals on the AD FS server | `Export-AADIntADFSCertificates` in PowerShell script block logs | Script block logging, event 4104 |
| Load a backdoor in the AD FS service | `C:\Windows\ADFS\version.dll` loaded by `Microsoft.IdentityServer.ServiceHost.exe` (FoggyWeb) | Sysmon image loads |

**Entra Identity Protection.** The `tokenIssuerAnomaly` risk detection flags SAML tokens whose claims look unusual for your issuer. It arrives as a risk event. Route it through the same queue as your AD FS alerts.

## Prevention and testing

Keep the token signing key in a hardware security module (HSM), which [Microsoft recommends](https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/identity/ad-fs/deployment/Best-Practices-Securing-AD-FS.md) for AD FS. The key can't leave the module. An attacker who steals both the configuration database and the DKM secret from your domain still has nothing to sign a forged token with. Moving sign-in to Entra ID retires the farm.

To test the audit ACE, read the secret with an administrator account that isn't the AD FS service account. `Select-Object Name` keeps the value off your screen and out of transcripts.

```powershell
$dkm = 'CN=ADFS,CN=Microsoft,CN=Program Data,DC=contoso,DC=com'
$query = @{ LDAPFilter = '(objectClass=contact)'; Properties = 'thumbnailPhoto' }
Get-ADObject -SearchBase $dkm @query | Select-Object Name
```

Test the federation rule in a spare tenant. Changing a live domain locks its users out.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [ADFS token signing and encryption certificates theft - Remote](https://detection.studio/labs/replay?test=T1552.004-10) |  |
| [CertUtil ExportPFX](https://detection.studio/labs/replay?test=T1552.004-11) | 3, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Azure Domain Federation Settings Modified](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_federation_modified.yml) | SigmaHQ/sigma | `Set federation settings on domain` only, so add `Set domain authentication` yourself |
| [Active Directory federated trust added](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/cloud-azure/azure-active-directory-new%20federated%20trust%20added.yaml) | mdecrevoisier/SIGMA-detection-rules | `Set domain authentication.` where the new value contains `federated`, from the Office 365 audit log (experimental) |
| [ADFS Database Named Pipe Connection By Uncommon Tool](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_adfs_namedpipe_connection_uncommon_tool.yml) | SigmaHQ/sigma | Connections to the WID pipe from processes outside the AD FS, Entra Connect and Defender for Identity allowlist |
| [SAML Token Issuer Anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_token_issuer_anomaly.yml) | SigmaHQ/sigma | Identity Protection's `tokenIssuerAnomaly` risk detection |
| [AADInternals PowerShell Cmdlets Execution - PsScript](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_aadinternals_cmdlets_execution.yml) | SigmaHQ/sigma | Any AADInternals cmdlet prefix in script block logs, including the certificate export |
| [Certificate Private Key Acquired](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/capi2/win_capi2_acquire_certificate_private_key.yml) | SigmaHQ/sigma | Every CAPI2 event 70, noisy until you scope it to your AD FS servers |
| [FoggyWeb Backdoor DLL Loading](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Malware/FoggyWeb/image_load_malware_foggyweb_nobelium.yml) | SigmaHQ/sigma | NOBELIUM's `version.dll` loader in the AD FS folder |

## References

- [Mandiant: Remediation and hardening strategies for Microsoft 365 to defend against UNC2452](https://cloud.google.com/blog/topics/threat-intelligence/remediation-and-hardening-strategies-for-microsoft-365-to-defend-against-unc2452)
- [Mandiant: Abusing AD FS replication to steal AD FS secrets over the network](https://cloud.google.com/blog/topics/threat-intelligence/abusing-replication-stealing-adfs-secrets-over-the-network)
- [Microsoft: FoggyWeb, targeted NOBELIUM malware leads to persistent backdoor](https://www.microsoft.com/en-us/security/blog/2021/09/27/foggyweb-targeted-nobelium-malware-leads-to-persistent-backdoor/)
- [Microsoft Sentinel: ADFS DKM Master Key Export](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/ADFS-DKM-MasterKey-Export.yaml)
- [Microsoft: Monitor changes to federation configuration in Entra ID](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-monitor-federation-changes)
- [Microsoft: AD FS troubleshooting, events and logging](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging)
- [ASD: Detecting and mitigating Active Directory compromises](https://www.cyber.gov.au/business-government/detecting-responding-to-threats/detecting-and-mitigating-active-directory-compromises)
- [ATT&CK T1606.002: SAML Tokens](https://attack.mitre.org/techniques/T1606/002/)
- [Mandiant: Recovering Active ADFS Signing Keys via Machine DPAPI](https://cloud.google.com/blog/topics/threat-intelligence/recovering-active-adfs-signing-keys-machine-dpapi/)
- [Splunk: Golden SAML, SolarWinds Continued](https://www.splunk.com/en_us/blog/security/a-golden-saml-journey-solarwinds-continued.html)
