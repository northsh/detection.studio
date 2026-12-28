# Pass the hash

> Catch NewCredentials logons from Mimikatz-style hash passing, and filter admins by the account they borrow.

Source: https://detection.studio/docs/deeper/pass-the-hash

> [!TIP] Page summary
> - Alert on event 4624 with `LogonType` `9` and `LogonProcessName` `seclogo` on workstations and servers.
> - Allow admins who use `runas /netonly` in a [filter file](https://detection.studio/docs/filtering) by `TargetUserName`, `TargetOutboundUserName` and host together, not by `TargetUserName` alone.
> - Hunt, rather than alert, on NTLM network logons for privileged accounts on the hosts they reach.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) | Windows creates a logon session on this computer for a user, computer or service | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Logon" for success |

## The attack

With an NT hash from a [hive dump](https://detection.studio/docs/deeper/hive-dumps) or LSASS, an attacker can authenticate as that account without ever cracking it. Mimikatz does it with `sekurlsa::pth /user:adm_jdoe /domain:contoso /ntlm:<hash> /run:cmd.exe`, which starts a process whose network credentials are the stolen ones while the local session stays as the attacker's current user. Cobalt Strike's `pth` command wraps the same call. Windows logs that new session on the attacker's host as event 4624 with logon type 9 (NewCredentials) and logon process `seclogo`, which is the same event `runas /netonly` produces, so an administrator using `runas` for a lab domain looks the same.

Event 4624 names two accounts here, and the difference decides whether a filter works. `TargetUserName` is the account that ran the tool on the local host, and `TargetOutboundUserName` is the account named in `/user:`, the one whose hash is being passed.

## Common rule failures

The rule follows SigmaHQ's [Successful Overpass the Hash Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_overpass_the_hash.yml). Contoso's admins use `runas /netonly /user:adm_<name>` from their own workstations every day, so someone added a filter to allow the admin accounts.

```sigma live exercise focus="6-12"
title: NewCredentials logon with seclogo
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '9'
    LogonProcessName: seclogo
  filter_admins:
    TargetUserName|startswith: 'adm_'
  condition: selection and not filter_admins
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker in jsmith's session passes adm_jdoe's hash with Mimikatz", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jsmith", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "Jane Doe runs a console as adm_jdoe with runas /netonly on her own workstation", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jdoe", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS17.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "LogonType": "2", "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate", "TargetUserName": "amoss", "TargetOutboundUserName": "-", "Computer": "WS05.contoso.com"}
]
```

Jane's `runas` still alerts, because `TargetUserName` holds `jdoe`, not the admin account. Before reading on, try to rewrite the filter so that Jane's console stays quiet and the attacker on WS05, borrowing the same admin account, still alerts.

## How to fix it

> [!SUCCESS]- Show the answer
> The filter moves to the borrowed account and pins it to the one workstation where its owner sits. An attacker who passes `adm_jdoe`'s hash anywhere else still alerts, and that includes the most likely case, where the hash came from a server Jane logged on to.

```sigma live focus="7-10"
title: NewCredentials logon with seclogo
id: 2e8b4c17-5a9d-4f60-b3e2-7c1d9a4f8e05
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '9'
    LogonProcessName: seclogo
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker in jsmith's session passes adm_jdoe's hash with Mimikatz", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jsmith", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "Jane Doe runs a console as adm_jdoe with runas /netonly on her own workstation", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jdoe", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS17.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "LogonType": "2", "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate", "TargetUserName": "amoss", "TargetOutboundUserName": "-", "Computer": "WS05.contoso.com"},
  {"_expect": true, "_note": "An attacker who stole Jane's session passes another admin's hash from her workstation", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jdoe", "TargetOutboundUserName": "adm_pkhan", "Computer": "WS17.contoso.com"}
]
```
```yaml filter focus="8-10"
title: Contoso admins use runas /netonly from their own workstations
logsource:
  product: windows
  service: security
filter:
  rules:
    - 2e8b4c17-5a9d-4f60-b3e2-7c1d9a4f8e05 # NewCredentials logon with seclogo
  selection:
    TargetUserName: jdoe
    TargetOutboundUserName: adm_jdoe
    Computer: WS17.contoso.com
  condition: not selection
```

The filter needs one entry per admin. That's tedious, but it keeps the exception as narrow as the habit it describes. If your admins work from privileged access workstations, filter on those hostnames instead and the file shrinks to a few lines.

## Passing the hash from outside

An operator who knows about the type 9 event avoids creating it. Impacket's `psexec.py -hashes`, `wmiexec.py` and `smbexec.py` send the hash straight from a Linux host through a SOCKS proxy, so no Windows host records a NewCredentials logon. What remains is on each target: event 4624 with `LogonType` `3` and `AuthenticationPackageName` `NTLM`, for an account that would normally use Kerberos.

In most domains this is a hunt. NTLM still turns up from printers, scanners and anything that connects by IP address. You should start with privileged accounts. An admin account authenticating with NTLM to a server it usually reaches with Kerberos is rare, so investigate it. SigmaHQ's [Pass the Hash Activity 2](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_pass_the_hash_2.yml) adds `KeyLength` `0` to narrow it further, which reduces noise but depends on how the client negotiated the session, so test it against your own logs first.

```sigma live focus="6-13"
title: NTLM network logon by an admin account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '3'
    AuthenticationPackageName: NTLM
    TargetUserName|startswith: 'adm_'
  filter_anonymous:
    TargetUserName: 'ANONYMOUS LOGON'
  condition: selection and not filter_anonymous
level: low
```
```json events
[
  {"_expect": true, "_note": "Impacket wmiexec reaches FS01 as adm_jdoe with a passed hash", "EventID": 4624, "LogonType": "3", "AuthenticationPackageName": "NTLM", "TargetUserName": "adm_jdoe", "IpAddress": "198.51.100.40", "Computer": "FS01.contoso.com"},
  {"_expect": false, "_note": "Jane opens a share on FS01 with Kerberos", "EventID": 4624, "LogonType": "3", "AuthenticationPackageName": "Kerberos", "TargetUserName": "adm_jdoe", "IpAddress": "192.0.2.17", "Computer": "FS01.contoso.com"},
  {"_expect": false, "_note": "A scanner sends a file to FS01 with NTLM", "EventID": 4624, "LogonType": "3", "AuthenticationPackageName": "NTLM", "TargetUserName": "svc_scanfeed", "IpAddress": "192.0.2.80", "Computer": "FS01.contoso.com"}
]
```

## Severity and blind spots

The type 9 rule belongs at `high` because little besides `runas /netonly` creates that logon. It misses passes made from outside Windows, and it misses overpass-the-hash with Rubeus `asktgt`, which turns the hash into a Kerberos ticket and shows up instead as an RC4 event 4768 from a host that normally asks for AES. The [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting) page covers reading encryption types on the domain controller. The lasting fix sits outside the SIEM, with unique local administrator passwords through LAPS and NTLM restricted for admin accounts, which leaves the hunt above with less noise to read through.

## Hunting tips

Elastic ships the type 9 `seclogo` logic as a new terms rule on `user.id` with a 10-day history. It keeps only SIDs that start with `S-1-5-21` or `S-1-12-1`. You get one alert the first time an account makes a NewCredentials logon. An admin's daily `runas /netonly` drops out after the first day without a filter entry. It's a good fit when you can't keep the per-admin filter above current, though an attacker who borrows an admin's own account on the admin's own workstation won't alert either.

Your next question after an alert is what the borrowed credentials ran. mdecrevoisier's rule notes give the join: the 4624's `TargetLogonId` matches the `SubjectLogonId` on event 4672 and the `TargetLogonId` on the process creation event 4688. That pulls up the `cmd.exe` or beacon started with `/run:`, and every command after it.

## Testing without Mimikatz

`runas /netonly` writes the same logon event as `sekurlsa::pth`, and Windows doesn't check the password you type, so an account that doesn't exist will do. Run it as an ordinary user and enter anything at the prompt. The fixed rule should alert on event 4624 with your own account in `TargetUserName` and `nobody` in `TargetOutboundUserName`.

```batch
runas /netonly /user:EXAMPLE\nobody cmd.exe
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Mimikatz Pass the Hash](https://detection.studio/labs/replay?test=T1550.002-1) | 6, up to high |
| [Invoke-WMIExec Pass the Hash](https://detection.studio/labs/replay?test=T1550.002-3) | 9, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Outgoing Logon with New Credentials](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_susp_logon_newcredentials.yml) | SigmaHQ/sigma | Every type 9 logon, without the `seclogo` condition, at low severity for hunting |
| [HackTool - Rubeus Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_rubeus.yml) | SigmaHQ/sigma | Rubeus command lines, including `asktgt /user:` for overpass-the-hash |
| [HackTool - Potential Impacket Lateral Movement Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_impacket_lateral_movement.yml) | SigmaHQ/sigma | The child processes `wmiexec.py` and friends leave on the target after a hash is passed from outside |
| [smbexec.py Service Installation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_hack_smbexec.yml) | SigmaHQ/sigma | The service `smbexec.py` installs on the target |
| [NTLM Logon](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/ntlm/win_susp_ntlm_auth.yml) | SigmaHQ/sigma | Event 8002 in the NTLM operational log, a baseline for the NTLM hunt |
| [Potential Pass the Hash Activity](https://github.com/SigmaHQ/sigma/blob/master/rules-placeholder/windows/builtin/security/win_security_potential_pass_the_hash.yml) | SigmaHQ/sigma | NTLM type 3 logons between workstations, using a `%Workstations%` placeholder you fill in a pipeline |

## References

- [SigmaHQ: Successful Overpass the Hash Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_overpass_the_hash.yml)
- [SigmaHQ: Pass the Hash Activity 2](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_pass_the_hash_2.yml)
- [Microsoft: Event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Elastic: Potential Pass-the-Hash (PtH) Attempt](https://github.com/elastic/detection-rules/blob/main/rules/windows/lateral_movement_alternate_creds_pth.toml)
- [mdecrevoisier: Mimikatz Pass-the-hash login](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-Pass-the-hash%20login%20with%20Mimikatz.yaml)
- [SpecterOps: Pass-the-Hash Is Dead, Long Live LocalAccountTokenFilterPolicy](https://specterops.io/blog/2017/03/16/pass-the-hash-is-dead-long-live-localaccounttokenfilterpolicy/)
- [Mimikatz: sekurlsa::pth](https://github.com/gentilkiwi/mimikatz/wiki/module-~-sekurlsa#pth)
- [ATT&CK T1550.002: Pass the Hash](https://attack.mitre.org/techniques/T1550/002/)
