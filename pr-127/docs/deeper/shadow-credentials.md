# Shadow credentials

> Catch an attacker who adds a public key in msDS-KeyCredentialLink and logs on as that account with a certificate.

Source: https://detection.studio/docs/deeper/shadow-credentials

An account can look unchanged even after someone has added a sign-in key and used it. To investigate, check the domain controller's events alongside the account's current settings.

> [!TIP] Page summary
> - Add an audit entry for writes to `msDS-KeyCredentialLink` on the domain root, so event 5136 covers user and computer objects.
> - Alert on every 5136 that adds a value to `msDS-KeyCredentialLink`, and allow your Entra Connect and AD FS accounts by exact name in a [filter file](https://detection.studio/docs/filtering).
> - Hunt event 4768 for certificate logons by accounts with no smart card or Windows Hello for Business enrollment, and join them to the 5136 on the same object.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 5136, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) | An attribute of an Active Directory object is written and the object's SACL audits writes to that attribute | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Directory Service Changes" for success, plus [an auditing entry](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) on the object |

## Keys in msDS-KeyCredentialLink

Anyone who can write `msDS-KeyCredentialLink` on an account can add their own key and request a TGT as that account, without touching its password. Windows Hello for Business stores each enrolled public key in that attribute of the user or computer, and a Windows Server 2016 or later domain controller accepts a PKINIT logon signed by the matching private key. Elad Shamir published the attack and the [Whisker](https://github.com/eladshamir/Whisker) tool in 2021, and [pyWhisker](https://github.com/ShutdownRepo/pywhisker) and Certipy's `shadow` command followed. The domain controller needs a server authentication certificate for PKINIT, which a domain with AD CS usually provides.

GenericWrite or GenericAll over the object is enough to add a key. So is the narrower right that BloodHound draws as the `AddKeyCredentialLink` edge. An NTLM relay of a computer account to LDAP can add a credential to that computer's own object. From the TGT, the attacker can recover the account's NT hash and carry on with [pass-the-hash](https://detection.studio/docs/deeper/pass-the-hash), or, with a domain controller's computer account, run [DCSync](https://detection.studio/docs/deeper/dcsync).

The timing matters with Certipy's `shadow auto`. Its [source](https://github.com/ly4k/Certipy/blob/main/certipy/commands/shadow.py) shows how a single run adds a key, authenticates with it, prints the NT hash and restores the previous value. An hour later, the attribute looks untouched. That leaves only the 5136 events and the certificate logon in event 4768.

## Common rule failures

The rule below combines a value prefix, an `MSOL_*` exclusion and the common habit of dropping computer accounts as writers. SigmaHQ's [Possible Shadow Credentials Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_possible_shadow_credentials_added.yml) matches every 5136 on the attribute and suggests `AttributeValue|contains: 'B:828'` as an optional tightening, and Elastic's prebuilt rule uses the same prefix and excludes any writer named `MSOL_*`.

```sigma live exercise focus="7-16"
title: Shadow credentials added (tuned too far)
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-KeyCredentialLink'
    AttributeValue|startswith: 'B:828:'
  filter_sync:
    SubjectUserName|startswith: 'MSOL_'
  filter_machine:
    SubjectUserName|endswith: '$'
  condition: selection and not 1 of filter_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Whisker run by the help desk account adds a key to adm_jdoe", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{6a1c2b0e-4f8d-4c1a-9e7b-2d5f3a8c9e01}"},
  {"_expect": true, "_note": "pyWhisker writes a key blob of a different length to srv-sql01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:826:0002000020000101F04D9B...:CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{0b7e4d21-93a6-4f2e-8c15-7a9d0e6b3f42}"},
  {"_expect": true, "_note": "An NTLM relay of WS042$ to LDAP writes a key to its own object", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001013B8E21...:CN=WS042,OU=Workstations,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{c3e9a7f0-12b4-4d6e-a8f1-5e0b9c2d7a63}"},
  {"_expect": false, "_note": "Entra Connect writes a Windows Hello for Business key back to jdoe", "EventID": 5136, "SubjectUserName": "MSOL_1a2b3c4d5e6f", "ObjectDN": "CN=jdoe,OU=Staff,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:000200002000010188D14A...:CN=jdoe,OU=Staff,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{8f2d6c3a-7b1e-4a90-b4c2-1e7f5d9a0b84}"},
  {"_expect": true, "_note": "An attacker writes a key through an account they named MSOL_backup", "EventID": 5136, "SubjectUserName": "MSOL_backup", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001019D0F6E...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{2e5a8b1d-6c4f-4e3a-9d07-b8c1f2a6e5d9}"},
  {"_expect": false, "_note": "Certipy's cleanup deletes the key it added a few seconds earlier", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14675", "OpCorrelationID": "{5d1f9e2c-0a7b-4c8d-b6e3-9f4a2c1d8e70}"}
]
```

The help desk write to `adm_jdoe` alerts. The rule misses three attacks and fires twice for one. Before reading on, try to find each failure in the events and decide what replaces the `B:828:` prefix and the two writer filters.

The `B:828:` prefix is the length field of the DN-binary value, in hex characters. It only matches key blobs of one size. Certipy's own source documents the format with a `B:826:` example. The `$` filter hides the relayed workstation, and the `MSOL_` prefix lets any account an attacker names that way through. With no `OperationType`, Certipy's restore step, a "Value Deleted" event, raises a second alert for the same attack.

## How to fix it

> [!SUCCESS]- Show the answer
> The fixed rule matches the attribute and the "Value Added" operation (`%%14674`, per the SigmaHQ rule's comments), without the length prefix. Both writer filters go, and the exclusions move into a filter file with exact names. The relayed `WS042$` write stays an alert. FalconForce's [FalconFriday rule](https://github.com/FalconForceTeam/FalconFriday/blob/main/0xFF-0275-Shadow_Credentials_Added_to_Account-Win.md) excludes computers writing their own key, as enrollment does that, and lists the NTLM relay as the blind spot it accepts. You're better off keeping self-writes in. Resolve each one by its `SubjectLogonId`. A relayed logon comes from the attacker's address while an enrollment write comes from the computer itself.

```sigma live focus="8-12"
title: Key credential added to an AD object
id: bac40936-e4d9-474c-94b7-21c17ff384b0
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-KeyCredentialLink'
    OperationType: '%%14674'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Whisker run by the help desk account adds a key to adm_jdoe", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{6a1c2b0e-4f8d-4c1a-9e7b-2d5f3a8c9e01}"},
  {"_expect": true, "_note": "pyWhisker writes a key blob of a different length to srv-sql01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:826:0002000020000101F04D9B...:CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{0b7e4d21-93a6-4f2e-8c15-7a9d0e6b3f42}"},
  {"_expect": true, "_note": "An NTLM relay of WS042$ to LDAP writes a key to its own object", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001013B8E21...:CN=WS042,OU=Workstations,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{c3e9a7f0-12b4-4d6e-a8f1-5e0b9c2d7a63}"},
  {"_expect": false, "_note": "Entra Connect writes a Windows Hello for Business key back to jdoe", "EventID": 5136, "SubjectUserName": "MSOL_1a2b3c4d5e6f", "ObjectDN": "CN=jdoe,OU=Staff,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:000200002000010188D14A...:CN=jdoe,OU=Staff,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{8f2d6c3a-7b1e-4a90-b4c2-1e7f5d9a0b84}"},
  {"_expect": true, "_note": "An attacker writes a key through an account they named MSOL_backup", "EventID": 5136, "SubjectUserName": "MSOL_backup", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001019D0F6E...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{2e5a8b1d-6c4f-4e3a-9d07-b8c1f2a6e5d9}"},
  {"_expect": false, "_note": "Certipy's cleanup deletes the key it added a few seconds earlier", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14675", "OpCorrelationID": "{5d1f9e2c-0a7b-4c8d-b6e3-9f4a2c1d8e70}"},
  {"_expect": false, "_note": "Device registration writes a key to a registered device object", "EventID": 5136, "SubjectUserName": "svc_adfs", "ObjectDN": "CN=8e2b4f1a-6d3c-4b7e-9a05-c1f8d2e6b930,CN=RegisteredDevices,DC=contoso,DC=com", "ObjectClass": "msDS-Device", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101C6A07B...:CN=8e2b4f1a-6d3c-4b7e-9a05-c1f8d2e6b930,CN=RegisteredDevices,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{9a3e7c5b-2f1d-4e8a-b0c6-4d9f1e2a7b35}"}
]
```
```yaml filter focus="8-13"
title: Expected key credential writers
logsource:
  product: windows
  service: security
filter:
  rules:
    - bac40936-e4d9-474c-94b7-21c17ff384b0 # Key credential added to an AD object
  entra_connect:
    SubjectUserName: MSOL_1a2b3c4d5e6f
  device_objects:
    ObjectClass: msDS-Device
  condition: not (entra_connect or device_objects)
```

The filter follows the two exclusions in Elastic's [prebuilt rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/credential_access_shadow_credentials.toml), the Entra Connect account and `msDS-Device` objects, with the sync account pinned by name. If you run on-premises key trust through AD FS, add that service account by exact name too. Keep the deletion events out of this rule and use them in the hunt below. There, a delete seconds after an add is the Certipy signature.

> [!WARNING] Users and computers need an audit entry
> Without an audit entry on the domain root, a key added to an admin user or a server goes unlogged. SigmaHQ's rule notes that the default audit policy doesn't cover user objects, and Microsoft's schema reference lists [no default audit entry](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) on computers either. OTRF's [Set-AuditRule](https://github.com/OTRF/Set-AuditRule) adds the entry from PowerShell.

## Hunting tips

- Group 5136 on `ObjectDN` and look for a "Value Added" and a "Value Deleted" by the same `SubjectUserName` within a few minutes. That pair is Certipy's `shadow auto` and pyWhisker's `remove`, and an enrollment flow doesn't do it.
- Event 4768 carries `CertIssuerName`, `CertSerialNumber` and `CertThumbprint` when the request used a certificate, per Microsoft's event documentation. Search for accounts that get a certificate TGT for the first time in 30 days and join them to a 5136 on the same account in the hour before. SigmaHQ's [PetitPotam Suspicious Kerberos TGT Request](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_susp_tgt_request.yml) shows the `CertThumbprint` pattern for computer accounts.
- Whisker writes a self-signed certificate. If your 4768 events show a certificate issuer for key trust logons, an issuer that matches none of your enterprise CAs should alert on Tier 0 accounts. Windows Hello for Business key trust [also signs in with a self-signed certificate](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/how-it-works-authentication), so leave out the accounts enrolled in it.
- List every object with a key:
  ```powershell
  Get-ADObject -LDAPFilter '(msDS-KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink
  ```
  A key on a domain controller, a service account or an admin without a Windows Hello enrollment is a finding by itself, and you can use the list as a [baseline](https://detection.studio/docs/baselining#baselining-a-behaviour-rule) for the rule's alerts.
- Give a [honeytoken](https://detection.studio/docs/deeper/honeytokens) admin account an ACL that BloodHound shows as writable from a help desk group, and alert on any 5136 on that object.
- Process and script block rules for `Whisker.exe`, `Invoke-Whisker`, `certipy shadow` and DSInternals' `Get-ADKeyCredential -Certificate` catch the run when it happens on a host with EDR (endpoint detection and response). pyWhisker and Certipy from a Linux box leave only the directory events.

## Prevention and testing

Attackers need write access to the target object. Start by cutting it. Look in BloodHound for `GenericWrite`, `GenericAll` and `AddKeyCredentialLink` edges that end at admin accounts and domain controllers. Remove the ones without an owner. Enforce LDAP signing and channel binding on every domain controller, which stops the relayed write.

To test the rule, give a spare account a key with [Whisker](https://github.com/eladshamir/Whisker). Then list the account's keys and remove the new one by its device ID. Use an account with no Windows Hello key.

```powershell
.\Whisker.exe add /target:keytest
.\Whisker.exe list /target:keytest
.\Whisker.exe remove /target:keytest /deviceid:<DeviceID from the list>
```

If no 5136 arrives, the audit entry is missing.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Possible Shadow Credentials Added](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_possible_shadow_credentials_added.yml) | SigmaHQ/sigma | Any 5136 on `msDS-KeyCredentialLink`, with the `B:828` and `%%14674` tightening left as comments |
| [PetitPotam Suspicious Kerberos TGT Request](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_susp_tgt_request.yml) | SigmaHQ/sigma | Certificate TGTs (4768 with a `CertThumbprint`) for computer accounts, the PKINIT half of a computer takeover |
| [HackTool - Certipy Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_certipy.yml) | SigmaHQ/sigma | Certipy on Windows, including `shadow auto` and `shadow list` |
| [HackTool - KrbRelay Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_krbrelay.yml) | SigmaHQ/sigma | KrbRelay with its `shadowcred` relay mode |
| [Malicious PowerShell Commandlets - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_malicious_commandlets.yml) | SigmaHQ/sigma | `Invoke-Whisker` among a long list of offensive cmdlets in script block logs |
| [DSInternals Suspicious PowerShell Cmdlets - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_dsinternals_cmdlets.yml) | SigmaHQ/sigma | DSInternals key credential cmdlets such as `New-ADKeyCredential` and `Get-ADKeyCredential` |

## References

- [SpecterOps: Shadow Credentials, Abusing Key Trust Account Mapping for Account Takeover](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [Elad Shamir: Whisker](https://github.com/eladshamir/Whisker)
- [ShutdownRepo: pyWhisker](https://github.com/ShutdownRepo/pywhisker)
- [Unit 42: Inside AD CS Escalation](https://unit42.paloaltonetworks.com/active-directory-certificate-services-exploitation/)
- [FalconForce: Shadow Credentials Added to Account](https://github.com/FalconForceTeam/FalconFriday/blob/main/0xFF-0275-Shadow_Credentials_Added_to_Account-Win.md)
- [Elastic: Potential Shadow Credentials added to AD Object](https://github.com/elastic/detection-rules/blob/main/rules/windows/credential_access_shadow_credentials.toml)
- [OTRF: Set-AuditRule](https://github.com/OTRF/Set-AuditRule)
- [ATT&CK T1556: Modify Authentication Process](https://attack.mitre.org/techniques/T1556/)
