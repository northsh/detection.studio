---
icon: hunt
title: DCSync
description: Alert when an account that is not a domain controller uses the directory replication rights.
badges: ["4662", "replication", "filters"]
attack: ["T1003.006"]
---

> [!TIP] Do this
> 1. Audit the replication rights on the domain root, then alert on event 4662 with any of the replication GUIDs in `Properties`.
> 2. Allow your domain controllers and your Entra Connect sync account by exact name in a [filter file](/docs/pipelines/filters). Never exclude every account that ends in `$`.

## Replication event 4662

DCSync asks a domain controller to replicate password data, the way a second domain controller would. The request needs the replication extended rights on the domain object, and the domain controller logs their use as event 4662 when the domain root carries an auditing ACE for them. [SigmaHQ's rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml) documents the setup: an ACE for Everyone on the domain root for both rights, plus `auditpol /set /subcategory:"Directory Service Access" /success:enable`.

| GUID in `Properties` | Right |
| --- | --- |
| `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes |
| `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes-All, which returns secrets |
| `89e95b76-444d-4c62-991a-0facbeda640c` | DS-Replication-Get-Changes-In-Filtered-Set |

`SubjectUserName` is the account that asked. Only domain controllers and a short list of sync tools have a reason to be there. The rule below, [T1003.006](https://attack.mitre.org/techniques/T1003/006/), follows the common pattern of excluding machine accounts.

```sigma live targets="splunk,esql@ecs_windows" focus="6-14"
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

The user attack and the harmless read pass, but the backup server's computer account replicates secrets unseen. Before reading on, try to exclude the domain controllers without hiding every other computer account.

## Allow named accounts

A trailing `$` says the account is a computer, and any computer account can hold replication rights. Attackers get one by compromising a server that was granted the rights, or by adding the rights to an account they created. SigmaHQ splits the case into a second rule, [Suspicious Machine Account Replication](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_machine_account.yml). I would rather run one rule and allow exact names, because the list of accounts that may replicate is short and changes only when you add a domain controller.

The fixed rule drops the `$` filter. The filter file allows the two domain controllers and the Entra Connect sync account. SigmaHQ excludes every name that starts with `MSOL_`. Pin the one name your sync server uses instead, because an attacker who grants an account replication rights can name it `MSOL_` too.

```sigma live targets="splunk,esql@ecs_windows" focus="7-13"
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

All five events pass. Generate the domain controller list from `Get-ADDomainController -Filter *` in the [CI job](/docs/ci) that deploys the rule, so a new domain controller never pages anyone.

> [!WARNING] The rights are the finding
> An alert from this rule on an account you did not expect means that account holds replication rights. Remove them after you respond, and audit the ACL on the domain root for other holders.

## References

- [SigmaHQ: Active Directory Replication from Non Machine Account](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml)
- [SigmaHQ: Suspicious Machine Account Replication](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_machine_account.yml)
- [Microsoft: Event 4662](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662)
- [Microsoft: Entra Connect accounts and permissions](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions)
- [ATT&CK T1003.006: DCSync](https://attack.mitre.org/techniques/T1003/006/)
