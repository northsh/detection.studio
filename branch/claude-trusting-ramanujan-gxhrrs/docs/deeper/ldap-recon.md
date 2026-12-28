# LDAP reconnaissance

> Catch AdFind and SharpHound enumeration from command lines, LDAP client traces and expensive-search events on domain controllers.

Source: https://detection.studio/docs/deeper/ldap-recon

> [!TIP] Page summary
> - Alert on AdFind and SharpHound by their switches, so a renamed binary still matches.
> - Where you collect LDAP client traces, alert on the search filters that only attack tooling sends, such as `DONT_REQ_PREAUTH` and LAPS password reads.
> - Turn on event 1644 on domain controllers with a high threshold and hunt in it weekly, because it is the only one of the three that sees a collector running from outside your endpoints.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Windows process creation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) | A new process starts, logged as Sysmon event 1, Security event 4688 or both | [Sysmon](https://detection.studio/docs/sources/windows-endpoint) event 1, an EDR sensor, or Security 4688 with [command lines on](https://detection.studio/docs/sources/windows#audit-policy) |
| [LDAP client traces, event 30](https://detection.studio/docs/sources/windows-channels#ldap-client-traces) | A program on the host sends an LDAP search through `wldap32.dll` while the debug trace is running (event 30) | An EDR sensor or SilkETW reading the `Microsoft-Windows-LDAP-Client` provider |

## The attack

Soon after landing, most intrusions ask the directory who the domain admins are, the hosts they log on to, the accounts that can be roasted and the trusts that lead elsewhere. AdFind answers each of those with one command line, and SharpHound collects the whole graph into a zip that BloodHound turns into attack paths. Any domain user may run these queries, so the question for a detection is whether the query looks like an administrator's or a collector's.

An operator has three ways to make that question harder, and the first is to rename `AdFind.exe`, which defeats a rule on `Image`. They run SharpHound in memory through `execute-assembly`, so its switches do not appear in a process creation event. Or they run a Python collector such as `bloodhound.py` from their own Linux box through a SOCKS proxy, and then no Windows endpoint you own records anything at all.

| Evidence | Where | Survives a rename | Survives in-memory | Survives an off-network collector |
| --- | --- | --- | --- | --- |
| Process creation | Endpoint | Yes, if the rule keys on switches | No | No |
| LDAP client ETW, event 30 | Endpoint | Yes | Yes | No |
| Directory Service event 1644 | Domain controller | Yes | Yes | Yes |

## Common rule failures

This rule keys on the binary's name and one filter that AdFind examples often show.

```sigma live exercise focus="6-9"
title: AdFind enumeration
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\AdFind.exe'
    CommandLine|contains: 'objectcategory=computer'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker lists every computer object with AdFind", "Image": "C:\\Users\\Public\\AdFind.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "AdFind.exe -f \"objectcategory=computer\" -csv name operatingSystem"},
  {"_expect": true, "_note": "The same attacker renames AdFind and dumps domain trusts", "Image": "C:\\ProgramData\\af.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "af.exe -gcb -sc trustdmp"},
  {"_expect": true, "_note": "The attacker lists accounts with adminCount set", "Image": "C:\\ProgramData\\af.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "af.exe -sc admincountdmp"},
  {"_expect": true, "_note": "An attacker runs SharpHound with every collection method", "Image": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\sh.exe", "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "sh.exe -c All --zipfilename ws05.zip"},
  {"_expect": false, "_note": "The helpdesk looks up one user's mail address with AdFind", "Image": "C:\\Tools\\AdFind.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "AdFind.exe -b dc=contoso,dc=com -f \"samaccountname=amoss\" mail"}
]
```

Only the first event alerts. Before reading on, try to catch the renamed binary, the trust dump, the `adminCount` dump and SharpHound while the helpdesk lookup stays quiet.

## How to fix it

> [!SUCCESS]- Show the answer
> AdFind's shortcuts such as `-sc trustdmp` and `-sc admincountdmp` are its own vocabulary, so matching them catches the tool under any name. A bare `objectcategory=` is plain LDAP filter syntax that `dsquery`, PowerShell and every admin script use too, so the rule only takes it after AdFind's `-f` switch. LDAP filters are usually written in brackets, so each spelling appears with and without one. The list below is a short slice of SigmaHQ's [PUA - AdFind Suspicious Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_pua_adfind_susp_usage.yml) and [HackTool - Bloodhound/Sharphound Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_bloodhound_sharphound.yml). SharpHound accepts `-c All` as well as `--CollectionMethods All`, so the rule lists both spellings.
>
> Contoso's identity team runs a nightly AdFind report from a scheduled job, which the filter file allows by its parent path.

```sigma live focus="7-27"
title: AD enumeration with AdFind or SharpHound
id: 6b2d9f41-3e7c-4a58-9c0d-8e1f5a7b2c63
logsource:
  product: windows
  category: process_creation
detection:
  selection_adfind:
    CommandLine|contains:
      - '-f "objectcategory='
      - '-f objectcategory='
      - '-f "(objectcategory='
      - '-f (objectcategory='
      - '-sc trustdmp'
      - '-sc dclist'
      - '-sc admincountdmp'
      - 'domainlist'
      - 'gpodmp'
      - 'subnetdmp'
      - 'computers_pwdnotreqd'
  selection_sharphound:
    CommandLine|contains:
      - ' -c All'
      - ' --CollectionMethods All'
      - ' -c DCOnly'
      - ' --CollectionMethods DCOnly'
      - 'Invoke-BloodHound'
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker lists every computer object with AdFind", "Image": "C:\\Users\\Public\\AdFind.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "AdFind.exe -f \"objectcategory=computer\" -csv name operatingSystem"},
  {"_expect": true, "_note": "An attacker lists every user, with the filter in brackets", "Image": "C:\\Users\\Public\\AdFind.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "AdFind.exe -f (objectcategory=person)"},
  {"_expect": true, "_note": "The same attacker renames AdFind and dumps domain trusts", "Image": "C:\\ProgramData\\af.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "af.exe -gcb -sc trustdmp"},
  {"_expect": true, "_note": "The attacker lists accounts with adminCount set", "Image": "C:\\ProgramData\\af.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "af.exe -sc admincountdmp"},
  {"_expect": true, "_note": "An attacker runs SharpHound with every collection method", "Image": "C:\\Users\\jsmith\\AppData\\Local\\Temp\\sh.exe", "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "sh.exe -c All --zipfilename ws05.zip"},
  {"_expect": false, "_note": "The helpdesk looks up one user's mail address with AdFind", "Image": "C:\\Tools\\AdFind.exe", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "AdFind.exe -b dc=contoso,dc=com -f \"samaccountname=amoss\" mail"},
  {"_expect": false, "_note": "The identity team's nightly report lists stale computer objects", "Image": "C:\\Tools\\AdFind.exe", "ParentImage": "C:\\Program Files\\Contoso\\IdReports\\runreport.exe", "CommandLine": "AdFind.exe -f \"objectcategory=computer\" lastLogonTimestamp -csv"}
]
```
```yaml filter focus="8-9"
title: Contoso identity team's nightly AdFind report
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6b2d9f41-3e7c-4a58-9c0d-8e1f5a7b2c63 # AD enumeration with AdFind or SharpHound
  selection:
    ParentImage: 'C:\Program Files\Contoso\IdReports\runreport.exe'
  condition: not selection
```

SharpHound started with no arguments runs its `Default` collection, which covers groups, sessions, local admins and trusts and matches none of these switches. A renamed SharpHound run bare gets past this rule. The LDAP trace and event 1644 sections below catch that case, because the searches are the same whatever the command line says. ` -c All` also matches any other program that takes a `-c` switch with the value `All`, so expect the odd false positive from internal tools and add them to the same filter file by path.

## LDAP client traces

SharpHound loaded in memory sends the same LDAP searches as the binary on disk, and Windows can record each search in the `Microsoft-Windows-LDAP-Client/Debug` ETW channel as event 30, with the filter in `SearchFilter`. That channel is not a normal event log, so you need an endpoint detection and response (EDR) agent that exposes it or a collector such as SilkETW. Busy workstations log heavily. Where you have it, the cheapest rule matches the filters that only attack tooling sends, and the values below come from SigmaHQ's [Potential Active Directory Reconnaissance/Enumeration Via LDAP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/ldap/win_ldap_recon.yml).

```sigma live focus="7-14"
title: LDAP search for roastable or privileged accounts
logsource:
  product: windows
  service: ldap
detection:
  selection:
    EventID: 30
    SearchFilter|contains:
      - '(userAccountControl:1.2.840.113556.1.4.803:=4194304)'
      - '(adminCount=1)'
      - 'ms-MCS-AdmPwd'
      - 'msDS-AllowedToDelegateTo'
      - 'msDS-AllowedToActOnBehalfOfOtherIdentity'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A collector searches for accounts that skip Kerberos pre-authentication", "EventID": 30, "SearchFilter": "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))", "ProcessId": 6120},
  {"_expect": true, "_note": "A collector searches for accounts with constrained delegation", "EventID": 30, "SearchFilter": "(msDS-AllowedToDelegateTo=*)", "ProcessId": 6120},
  {"_expect": false, "_note": "Outlook looks up a colleague's address", "EventID": 30, "SearchFilter": "(&(objectClass=user)(mail=amoss@contoso.com))", "ProcessId": 4410}
]
```

The first value is the AS-REP roasting search, the same flag the [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting) page detects being turned on. It's best to keep this list short and specific, as SigmaHQ's full list also matches `(objectClass=user)` and fires on every mail client in the building.

## Expensive searches on domain controllers

Event 1644 in the Directory Service log records LDAP searches that cross a cost threshold, with the client IP, the filter, the base DN and the number of entries visited and returned. It is the one source that sees `bloodhound.py` running from an attacker's laptop, because the search still reaches your domain controller. It's off by default. Set `15 Field Engineering` to `5` under `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics`, and raise `Expensive Search Results Threshold` under `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters` so that only large result sets are logged.

The event's fields arrive as positional data, so their names depend on your forwarder, and a Sigma rule against them should wait until a few events have shown up in your own SIEM. You should hunt in 1644 instead. Group by client IP and filter, and look for one client that returned most of the user and computer objects in the domain within a few minutes. A collector run produces that pattern, while backup and identity sync servers produce it on a schedule you can learn in a week.

## Severity and blind spots

You can run the process rule at `high`, as AdFind and SharpHound have no business on a user's workstation, and the LDAP client rule at `medium`, since some administration tools send the delegation searches too. Neither rule sees a collector that runs off your endpoints, so the 1644 hunt sits beside them. A [honey account](https://detection.studio/docs/deeper/honeytokens) with `adminCount=1` and an SPN catches the next step, when the attacker acts on what the collector found.

## Hunting tips

A decoy user with an audit entry turns any bulk read into event 4662 on the domain controller. Audit "Read all properties" for the `Everyone` principal on that one object, the requirement SigmaHQ's AD user enumeration rule states. A collector that dumps users reads it, while an administrator looking up a named colleague rarely does. The event carries the reader's `SubjectLogonId`, and mdecrevoisier's honeypot rule joins it to `TargetLogonId` in event 4624 on the same domain controller to recover the source address. That also covers `bloodhound.py` from a laptop. SigmaHQ's rule excludes machine accounts and accounts starting `MSOL_`, as the Entra Connect sync account reads every user. Your backup and identity governance accounts need the same exclusion in a filter file.

SharpHound's session collection touches each computer it targets as well as the directory, and SigmaHQ's SharpHound Recon Sessions rule catches the RPC call to the server service interface `4b324fc8-1670-01d3-1278-5a47bf6ee188`, opnum 12, where RPC Firewall is deployed. Without it, mdecrevoisier's Kerberos rule looks for one client asking for service tickets (event 4769) to many computer accounts within minutes. That needs only the domain controller logs you already collect.

## Testing with Atomic Red Team

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) runs AdFind with `-f (objectcategory=person)`, and the fixed rule should alert on the command line. It needs a domain-joined host for the search itself to return anything.

```powershell
$guid = 'e1ec8d20-509a-4b9a-b820-06c9b2da8eb7'
Invoke-AtomicTest T1087.002 -TestGuids $guid -GetPrereqs
Invoke-AtomicTest T1087.002 -TestGuids $guid
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Adfind - Enumerate Active Directory Admins](https://detection.studio/labs/replay?test=T1087.002-6) | 1, up to high |
| [Adfind - Enumerate Active Directory Trusts](https://detection.studio/labs/replay?test=T1482-5) | 7, up to high |
| [Adfind - Query Active Directory Groups](https://detection.studio/labs/replay?test=T1069.002-8) | 6, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Renamed AdFind Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_renamed_adfind.yml) | SigmaHQ/sigma | AdFind's dump switches and import hashes, whatever the file is called |
| [PUA - Suspicious ActiveDirectory Enumeration Via AdFind.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_pua_adfind_enumeration.yml) | SigmaHQ/sigma | Password policy reads, `admincountdmp` and Exchange address dumps |
| [BloodHound Collection Files](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_bloodhound_collection.yml) | SigmaHQ/sigma | SharpHound's default output names, which survive in-memory execution |
| [Potential AD User Enumeration From Non-Machine Account](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_user_enumeration.yml) | SigmaHQ/sigma | Event 4662 reads of user objects, once a read SACL is in place |
| [SharpHound Recon Sessions](https://github.com/SigmaHQ/sigma/blob/master/rules/application/rpc_firewall/rpc_firewall_sharphound_recon_sessions.yml) | SigmaHQ/sigma | Session enumeration over RPC, logged by RPC Firewall |
| [Active Directory honeypot enumerated by a suspicious host (Bloodhound)](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-honeypot%20account%20discovery.yaml) | mdecrevoisier/SIGMA-detection-rules | Experimental. Event 4662 on a decoy object's GUID |
| [SharpHound host enumeration over Kerberos](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-SharpHound%20host%20enumeration%20over%20Kerberos.yaml) | mdecrevoisier/SIGMA-detection-rules | Experimental. A burst of event 4769 tickets for computer accounts from one client |

## References

- [SigmaHQ: PUA - AdFind Suspicious Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_pua_adfind_susp_usage.yml)
- [SigmaHQ: HackTool - Bloodhound/Sharphound Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_bloodhound_sharphound.yml)
- [SigmaHQ: Potential Active Directory Reconnaissance/Enumeration Via LDAP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/ldap/win_ldap_recon.yml)
- [SharpHound: collection methods](https://github.com/SpecterOps/SharpHound)
- [ATT&CK T1087.002: Domain Account](https://attack.mitre.org/techniques/T1087/002/)
- [Huntress: Event 5156 correlation, proving source IP attribution is possible](https://www.huntress.com/blog/ldap-active-directory-detection-part-5b)
- [Huntress: netlogon.log coverage that event 1644 misses](https://www.huntress.com/blog/ldap-active-directory-detection-part-six)
- [Unit 42: Lightweight Directory Access Protocol based attacks](https://unit42.paloaltonetworks.com/lightweight-directory-access-protocol-based-attacks)
