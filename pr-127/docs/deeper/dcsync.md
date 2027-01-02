# DCSync

> Alert when an account that is not a domain controller uses the directory replication rights.

Source: https://detection.studio/docs/deeper/dcsync

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4662, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662) | An account uses a right on an Active Directory object whose SACL audits that right for that account | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Directory Service Access" for success, plus [an auditing entry](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) on the object |

## Event 4662 during DCSync

Watching for access to `ntds.dit` on disk won't tell you whether someone has used DCSync. An attacker can obtain every hash in the domain by posing as another domain controller and requesting replication of password data. Check which accounts hold the replication extended rights on the domain object. DCSync needs those rights.

Event 4662 records each use of those rights, but only for accounts that an auditing ACE on the domain root covers. The [default ACEs](https://detection.studio/docs/sources/active-directory#audit-entries-on-objects) stop at Administrators and Domain Users, so check them before anything else. [SigmaHQ's rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml) documents the setup, an ACE for `Everyone` on the domain root covering the first two rights in the table. Add the third by hand.

| GUID in `Properties` | Right |
| --- | --- |
| `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes |
| `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes-All, which returns secrets |
| `89e95b76-444d-4c62-991a-0facbeda640c` | DS-Replication-Get-Changes-In-Filtered-Set |

`SubjectUserName`, the account that asked, is the field to build on. In a healthy domain only the domain controllers and a short list of sync tools ever appear there. That makes this one of the quietest high-value rules you can run. The rule below for [T1003.006](https://attack.mitre.org/techniques/T1003/006/) follows the common pattern of excluding machine accounts to get rid of the domain controllers.

```sigma live exercise focus="6-14"
title: DCSync by a non-machine account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
      - '89e95b76-444d-4c62-991a-0facbeda640c'
  filter_machine:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_machine
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker logged on as adm_jdoe replicates password data from DC01", "EventID": 4662, "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "Domain controller DC02 replicates changes from DC01", "EventID": 4662, "SubjectUserName": "DC02$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": true, "_note": "An attacker uses the computer account of a backup server that was granted replication rights", "EventID": 4662, "SubjectUserName": "BKP01$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "An administrator reads the properties of a user object", "EventID": 4662, "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "AccessMask": "0x10", "Properties": "%%7684 {77b5b886-944a-11d1-aebd-0000f80367c1} {bf967aba-0de6-11d0-a285-00aa003049e2}"}
]
```

Compare the two attacks in the test results. The attack from a user account raises an alert, but the backup server's computer account replicates secrets unnoticed. The harmless read stays quiet. Before reading on, try to exclude only the domain controllers while keeping other computer accounts in view.

## Allow named accounts

> [!SUCCESS]- Show the answer
> Allow exact account names in one rule. The list of accounts that may replicate is short and only changes when you add a domain controller. A trailing `$` tells you the account is a computer. Nothing stops a computer account from holding replication rights. Attackers end up with one either by compromising a server that was granted the rights years ago, or by adding the rights to a machine account they created themselves. SigmaHQ handles this with a second rule, [Suspicious Machine Account Replication](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_machine_account.yml).
>
> So the fixed rule drops the `$` filter. A filter file allows the two domain controllers and the Entra Connect sync account by name. SigmaHQ excludes every name that starts with `MSOL_` for the sync account. The safer choice is to pin the single name your sync server uses instead. An attacker who can grant an account replication rights can also name it `MSOL_something`.

```sigma live focus="7-13"
title: DCSync by an account that is not a domain controller
id: 5071c509-e10d-49e5-926d-74aae4453bc7
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
      - '89e95b76-444d-4c62-991a-0facbeda640c'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker logged on as adm_jdoe replicates password data from DC01", "EventID": 4662, "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "Domain controller DC02 replicates changes from DC01", "EventID": 4662, "SubjectUserName": "DC02$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": true, "_note": "An attacker uses the computer account of a backup server that was granted replication rights", "EventID": 4662, "SubjectUserName": "BKP01$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "The Entra Connect sync account replicates password hashes on its schedule", "EventID": 4662, "SubjectUserName": "MSOL_1a2b3c4d5e6f", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": true, "_note": "An attacker replicates secrets with an account they named to look like the sync account", "EventID": 4662, "SubjectUserName": "MSOL_backup", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"}
]
```
```yaml filter focus="8-15"
title: Accounts allowed to replicate
logsource:
  product: windows
  service: security
filter:
  rules:
    - 5071c509-e10d-49e5-926d-74aae4453bc7 # DCSync by an account that is not a domain controller
  domain_controllers:
    SubjectUserName:
      - DC01$
      - DC02$
  entra_connect:
    SubjectUserName: MSOL_1a2b3c4d5e6f
  condition: not (domain_controllers or entra_connect)
```

Generate the list from `Get-ADDomainController -Filter *` in the [CI job](https://detection.studio/docs/detection-as-code/deployment) that deploys the rule. A hand-kept list goes stale the day someone promotes a new domain controller. That server then pages you.

> [!WARNING] The rights are the finding
> An alert from this rule on an account you didn't expect means that account holds replication rights. Remove them after you respond, and audit the ACL on the domain root for other holders.

## Hunting tips

Your allow list trusts the sync account. The server it runs on is a domain controller in all but name. In the Storm-0501 intrusion [Microsoft described in 2025](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/), the actor had compromised an Entra Connect Sync server that had no Defender for Endpoint sensor, and also ran DCSync against a domain controller. You should treat that server as tier 0, with endpoint telemetry and a page on any interactive logon. A replication request from its account will pass your filter whoever sent it.

A network sensor still sees DCSync after someone removes the SACL that the 4662 rule depends on. DCSync calls `IDL_DRSGetNCChanges` on the MS-DRSR interface `e3514235-4b06-11d1-ab04-00c04fc2dcd2`. The [MSRPC-to-ATT&CK notes](https://github.com/jsecurity101/MSRPC-to-ATTACK/blob/main/documents/MS-DRSR.md) on that interface treat domain controller to domain controller as the normal path for it. If Zeek watches your domain controller segment, a `DRSGetNCChanges` operation in `dce_rpc.log` from any address outside your domain controller subnets is the same finding, with the source IP included.

Suricata needs two rules for the same traffic, because the DRSUAPI bind and the `DsGetNCChanges` request travel in separate packets of one TCP stream. NVISO's [DCSync rules](https://blog.nviso.eu/2021/11/15/detecting-dcsync-and-dcshadow-network-traffic/) set a flowbit on the bind with `noalert`, then alert on the request when the flowbit is set.

## Prevention and testing

DCSync needs replication rights on the domain root. The prevention is a short list of who holds them. This lists every holder. Remove any that isn't a domain controller group, a built-in administrators group or your sync account.

```powershell
Import-Module ActiveDirectory
$rights = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
(Get-Acl "AD:\$((Get-ADDomain).DistinguishedName)").Access |
  Where-Object { $rights -contains $_.ObjectType.Guid } |
  Select-Object IdentityReference, ObjectType
```

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) runs Mimikatz against the `krbtgt` account and prints its hash, so use a lab domain. Run it from an account that holds the rights, or the request fails and the rule has nothing to match.

```powershell
Invoke-AtomicTest T1003.006 -TestGuids 129efd28-8497-4c87-a1b0-73b9a870ca3e
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Run DSInternals Get-ADReplAccount](https://detection.studio/labs/replay?test=T1003.006-2) | 1, up to medium |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Powerview Add-DomainObjectAcl DCSync AD Extend Right](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_account_backdoor_dcsync_rights.yml) | SigmaHQ/sigma | Event 5136 when the replication GUIDs are added to an ACL, which catches the backdoor before it's used |
| [Possible DCSync Attack](https://github.com/SigmaHQ/sigma/blob/master/rules/application/rpc_firewall/rpc_firewall_dcsync_attack.yml) | SigmaHQ/sigma | MS-DRSR calls from hosts that aren't domain controllers, logged by the open source RPC Firewall |
| [Possible Impacket Secretsdump.py Activity](https://github.com/mbabinski/Sigma-Rules/blob/main/2023_Impacket/secretsdump/zeek_dce_impacket_rpc_secretsdump.yml) | mbabinski/Sigma-Rules | Experimental. `DRSGetNCChanges` in Zeek's DCE-RPC log, with no Windows auditing needed |
| [Replication privileges accessed to perform DCSync attack](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-replication%20privilege%20accessed%20%28SecretDump%2C%20DCsync%29.yaml) | mdecrevoisier/SIGMA-detection-rules | Experimental. The 4662 rule with `AccessMask: 0x100` added, and the same `$` exclusion this page removes |
| [Suspicious Get-ADReplAccount](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_get_adreplaccount.yml) | SigmaHQ/sigma | The DSInternals cmdlet that replicates every account, seen in script block logs on the client |

## References

- [SigmaHQ: Active Directory Replication from Non Machine Account](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml)
- [SigmaHQ: Suspicious Machine Account Replication](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_machine_account.yml)
- [Microsoft: Event 4662](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662)
- [Microsoft: Entra Connect accounts and permissions](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions)
- [Microsoft: Storm-0501's evolving techniques lead to cloud-based ransomware](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/)
- [jsecurity101: MS-DRSR in MSRPC-to-ATT&CK](https://github.com/jsecurity101/MSRPC-to-ATTACK/blob/main/documents/MS-DRSR.md)
- [ATT&CK T1003.006: DCSync](https://attack.mitre.org/techniques/T1003/006/)
- [NVISO: Detecting DCSync and DCShadow Network Traffic](https://blog.nviso.eu/2021/11/15/detecting-dcsync-and-dcshadow-network-traffic/)
