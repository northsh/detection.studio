# Authentication coercion

> Catch PetitPotam, PrinterBug and DFSCoerce calls on your domain controllers, and the relayed logon that follows them on AD CS.

Source: https://detection.studio/docs/deeper/coercion

> [!TIP] Page summary
> - Turn on "Detailed File Share" auditing on your domain controllers and AD CS servers, and alert on event 5145 for the `efsrpc`, `netdfs`, `spoolss` and `Fssagentrpc` pipes plus anonymous `lsarpc`.
> - Allow your admin jump hosts by IP in a [filter file](https://detection.studio/docs/filtering), not by account.
> - On the AD CS servers, alert when a domain controller's computer account logs on with NTLM. That catches the relay whichever coercion method started it.
> - Block the coercion interfaces with RPC filters on your domain controllers and audit what still gets through.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145) | A client asks for access to a file, folder or named pipe over a share and Windows checks the request | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Detailed File Share" for success |
| [Security 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) | Windows creates a logon session on this computer for a user, computer or service | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Logon" for success |

## Forced authentication to a relay

Coercion tricks a server into authenticating to a host the attacker picks. The attacker calls an RPC method that takes a UNC path, such as `EfsRpcOpenFileRaw` in MS-EFSRPC, and points the path at their own box. The domain controller connects out as `DC01$` and hands over its NTLM authentication. The attacker relays it to the AD CS web enrollment endpoint for a certificate in the domain controller's name, or to LDAP. A certificate for `DC01$` gets you a Kerberos ticket for it and from there a [DCSync](https://detection.studio/docs/deeper/dcsync).

| Tool | Protocol | Pipes it opens | Interface UUID |
| --- | --- | --- | --- |
| PetitPotam | MS-EFSRPC | `lsarpc`, `efsrpc` | `c681d488-d850-11d0-8c52-00c04fd90f7e`, `df1941c5-fe89-4e79-bf10-463657acf44d` |
| PrinterBug, SpoolSample | MS-RPRN | `spoolss` | `12345678-1234-abcd-ef00-0123456789ab` |
| DFSCoerce | MS-DFSNM | `netdfs` | `4fc742e0-4a10-11cf-8273-00aa004ae673` |
| ShadowCoerce | MS-FSRVP | `Fssagentrpc` | `a8e0653c-2744-4389-a61d-7373df8b2292` |

Check whether the call came from an authenticated user before you draw conclusions about the patch. PetitPotam's README describes Microsoft's August 2021 fix for CVE-2021-36942 as incomplete. The patch reportedly blocks the anonymous call, but an authenticated domain user can still make it.

The README also says the tool prefers `lsarpc` as that pipe is more common, and that it needs no credentials against a domain controller. The UUIDs and pipe names in the table come from the [Coercer](https://github.com/p0dalirius/Coercer) source, which tries each method it knows in turn.

Coercion went from proof of concept to ransomware playbook within weeks. Symantec reported in August 2021 that LockFile ransomware operators got in through Exchange servers, then used PetitPotam to take over a domain controller, and copied the ransomware into SYSVOL so clients ran it when they next authenticated.

## Common rule failures

The first public rules for [T1187](https://attack.mitre.org/techniques/T1187/) matched PetitPotam's original proof of concept, an anonymous bind to `lsarpc`. They came out within weeks, and SigmaHQ and Splunk still ship that match. It reads event 5145, which Windows writes when a client opens a named pipe on the `IPC$` share.

```sigma live exercise focus="6-12"
title: PetitPotam anonymous pipe access
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName|endswith: '\IPC$'
    RelativeTargetName: lsarpc
    SubjectUserName: ANONYMOUS LOGON
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Unpatched DC01 receives PetitPotam over an anonymous lsarpc bind", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PetitPotam with a phished user's password over the efsrpc pipe", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "efsrpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "DFSCoerce against DC02 with the same user", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PrinterBug through the print spooler on DC02", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "spoolss", "AccessMask": "0x3"},
  {"_expect": false, "_note": "A workstation looks up a SID through LSA, as every domain member does", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "WKS042$", "SubjectDomainName": "CONTOSO", "IpAddress": "192.0.2.42", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"}
]
```

The rule catches the 2021 proof of concept and misses the other three attacks, which come from a user account and each use a different pipe. Before reading on, try to widen the rule so it catches all four attacks while the workstation's `lsarpc` lookup stays quiet.

## How to fix it

> [!SUCCESS]- Show the answer
> Domain members open `lsarpc` on a domain controller all day, so you can't alert on that pipe for authenticated users. The other coercion pipes are quiet on a domain controller: clients have little reason to call EFS, DFS namespace management, the print spooler or the VSS agent there. So the fixed rule keeps anonymous `lsarpc` and adds the other four pipes for any account. Put it on your AD CS servers too, as an attacker who coerces the CA's own computer account can relay that elsewhere.

```sigma live focus="7-21"
title: Authentication coercion pipe opened
id: 01d21938-31e9-4929-a70f-a09b3c940259
logsource:
  product: windows
  service: security
detection:
  selection_pipes:
    EventID: 5145
    ShareName|endswith: '\IPC$'
    RelativeTargetName:
      - efsrpc
      - netdfs
      - spoolss
      - Fssagentrpc
  selection_anonymous:
    EventID: 5145
    ShareName|endswith: '\IPC$'
    RelativeTargetName: lsarpc
    SubjectUserName: ANONYMOUS LOGON
  condition: 1 of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "Unpatched DC01 receives PetitPotam over an anonymous lsarpc bind", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PetitPotam with a phished user's password over the efsrpc pipe", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "efsrpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "DFSCoerce against DC02 with the same user", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PrinterBug through the print spooler on DC02", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "spoolss", "AccessMask": "0x3"},
  {"_expect": false, "_note": "A workstation looks up a SID through LSA, as every domain member does", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "WKS042$", "SubjectDomainName": "CONTOSO", "IpAddress": "192.0.2.42", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"},
  {"_expect": false, "_note": "An admin edits a DFS namespace from the jump host", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "192.0.2.10", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"},
  {"_expect": true, "_note": "The same admin account calls DFS from a workstation it doesn't belong on", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\*\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"}
]
```
```yaml filter focus="8-11"
title: Admin hosts that manage DFS and printers
logsource:
  product: windows
  service: security
filter:
  rules:
    - 01d21938-31e9-4929-a70f-a09b3c940259 # Authentication coercion pipe opened
  jump_hosts:
    IpAddress:
      - 192.0.2.10
      - 192.0.2.11
  condition: not jump_hosts
```

Allow the jump hosts by IP and not by account. An attacker who coerces a domain controller often does it with a stolen admin account. The last event above shows that account calling from a box it has no reason to use. Your print servers' admins may need the same treatment for `spoolss`, so add their hosts to the list as you find them.

An authenticated EFSRPC call over `lsarpc`, `samr`, `netlogon` or `lsass` gets past the pipe rule. It looks like normal traffic in 5145. Coercer's MS-EFSR methods bind through those pipes too, so you need a second signal that doesn't care which pipe started it.

### The relayed logon on AD CS

An NTLM network logon by a domain controller should alert. Domain controllers talk Kerberos to member servers. Whatever coercion method the attacker uses, that logon ends up on the relay target. On an AD CS server that's event 4624 for `DC01$` with `AuthenticationPackageName` set to `NTLM`, and `IpAddress` set to the relay box, not the domain controller.

```sigma live focus="7-13"
title: Domain controller account logs on with NTLM
id: 09d6f4ec-bfd0-435a-963e-fec608f26d17
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: NTLM
    TargetUserName:
      - DC01$
      - DC02$
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "The CA's IIS logs DC01$ relayed from the attacker's host", "EventID": 4624, "Computer": "CA01.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "LogonType": 3, "AuthenticationPackageName": "NTLM", "LmPackageName": "NTLM V2", "IpAddress": "198.51.100.23", "WorkstationName": "DC01"},
  {"_expect": false, "_note": "DC01 reads a share on the CA with Kerberos", "EventID": 4624, "Computer": "CA01.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "LogonType": 3, "AuthenticationPackageName": "Kerberos", "LmPackageName": "-", "IpAddress": "192.0.2.5", "WorkstationName": "-"},
  {"_expect": false, "_note": "A user enrols for a certificate through web enrollment with NTLM", "EventID": 4624, "Computer": "CA01.contoso.com", "TargetUserName": "jdoe", "TargetDomainName": "CONTOSO", "LogonType": 3, "AuthenticationPackageName": "NTLM", "LmPackageName": "NTLM V2", "IpAddress": "192.0.2.42", "WorkstationName": "WKS042"}
]
```

Keep the list of domain controllers up to date in CI by following the [DCSync page](https://detection.studio/docs/deeper/dcsync#allow-named-accounts) and using `Get-ADDomainController`. Run the rule on each server that accepts NTLM from those controllers. That includes potential relay targets such as LDAP on another domain controller or an SMB server without signing.

## Hunting tips

- Keep only 5145 events whose `ShareName` ends in `IPC$` in your Windows Event Forwarding subscription or forwarder config, and the cost drops to a fraction. Detailed File Share auditing on a domain controller also logs each SYSVOL and NETLOGON read by domain members.
- A coerced domain controller opens SMB (445) or, through the WebClient service, HTTP (80) to the listener. Domain controllers rarely start SMB sessions to workstation subnets, so a firewall or Sysmon event 3 rule for that direction catches coercion methods you haven't heard of yet.
- Zeek's `dce_rpc.log` records the operation name, so `operation` starting with `efs` against a domain controller names the call even when it came over `lsarpc`.
- After an ESC8 relay (NTLM relayed to AD CS web enrollment) the attacker asks for a TGT with the stolen certificate, which shows up as event 4768 for a computer account with a `CertThumbprint`. SigmaHQ's PetitPotam TGT rule below covers that step.

- [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting): More on reading event 4768.

## Prevention and testing

Take away the relay first. Turn on Extended Protection for Authentication and HTTPS for AD CS web enrollment, as KB5005413 describes, or remove the role. Then enforce LDAP signing, LDAP channel binding and SMB signing. After that, a coercion alert means someone tried and failed, and it still needs an incident.

RPC filters stop the call itself. Add a `netsh rpc filter` rule that blocks each interface UUID from the table, and keep a permit rule with `audit=enable` for any you can't block, such as EFSRPC on file servers that use it. The permitted calls reach the Security log once you turn on the "RPC Events" subcategory. [RPCFilterManager](https://github.com/MichaelGrafnetter/RPCFilterManager) manages the filters and the auditing for you.

> [!WARNING] Patching leaves the methods open
> The 2021 fix targeted the anonymous EFSRPC call. Coercer still lists authenticated methods for all four protocols in the table, so plan on them working for any domain user until you block them with RPC filters or turn off the service.

Opening the pipe is enough to test the first rule. It reads pipe names, and nothing is coerced. Run this from an ordinary workstation, and the rule should alert with `RelativeTargetName` set to `netdfs`.

```powershell
$pipe = [IO.Pipes.NamedPipeClientStream]::new('dc01.contoso.com', 'netdfs')
$pipe.Connect(3000)
$pipe.Dispose()
```

The PetitPotam test in Atomic Red Team won't alert on a patched domain controller. [The tool](https://github.com/topotam/PetitPotam/blob/main/PetitPotam/PetitPotam.cpp) goes through `lsarpc` with your own account, which is the blind spot above.

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [PetitPotam](https://detection.studio/labs/replay?test=T1187-1) | 3, up to critical |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Possible PetitPotam Coerce Authentication Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_network_share.yml) | SigmaHQ/sigma | The anonymous `lsarpc` bind from the broken rule above, which misses authenticated calls |
| [DCERPC SMB Spoolss Named Pipe](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_dce_rpc_smb_spoolss_named_pipe.yml) | SigmaHQ/sigma | Event 5145 on the `spoolss` pipe for PrinterBug, for any account |
| [Potential PetitPotam Attack Via EFS RPC Calls](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_dce_rpc_potential_petit_potam_efs_rpc_call.yml) | SigmaHQ/sigma | Zeek `dce_rpc` operations starting with `efs`, whichever pipe carried them |
| [SMB Spoolss Name Piped Usage](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_dce_rpc_smb_spoolss_named_pipe.yml) | SigmaHQ/sigma | Zeek `smb_files` access to `spoolss` on `IPC$` |
| [PetitPotam Suspicious Kerberos TGT Request](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_petitpotam_susp_tgt_request.yml) | SigmaHQ/sigma | Event 4768 for a computer account with a certificate, the step after an ESC8 relay |
| [Discovery for print spooler bug abuse via named pipe](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-os/win-os-print%20spooler%20bug%20discovery%20via%20named%20pipe.yaml) | mdecrevoisier/SIGMA-detection-rules | Experimental. Counts `spoolss` opens with the `AccessMask` values printerbug.py and Get-SpoolStatus.ps1 use, per source IP |
| [Potential SMB Relay Attack Tool Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_relay_attacks_tools.yml) | SigmaHQ/sigma | PetitPotam and potato relay tools by image name on the attacker's Windows host |
| [Potential Kerberos Coercion by Spoofing SPNs via DNS Manipulation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberos_coercion_via_dns_object.yml) | SigmaHQ/sigma | Experimental. The marshaled DNS record attackers add to coerce Kerberos instead of NTLM |

## References

- [Symantec: LockFile ransomware uses PetitPotam to compromise Windows domain controllers](https://www.security.com/threat-intelligence/lockfile-ransomware-new-petitpotam-windows)
- [SpecterOps: Certified Pre-Owned](https://specterops.io/research/certified-pre-owned/)
- [Microsoft: PetitPotam, Defender for Identity has it covered](https://techcommunity.microsoft.com/blog/microsoft-security-blog/petitpotam-microsoft-defender-for-identity-has-it-covered/2656271)
- [Microsoft: How Defender for Identity protects against DFSCoerce](https://techcommunity.microsoft.com/blog/microsoft-security-blog/how-microsoft-defender-for-identity-protects-against-dfscoerce/3562912)
- [Akamai: Guide to RPC filters](https://www.akamai.com/blog/security/guide-rpc-filter)
- [Splunk: PetitPotam Network Share Access Request](https://github.com/splunk/security_content/blob/develop/detections/endpoint/petitpotam_network_share_access_request.yml)
- [topotam: PetitPotam](https://github.com/topotam/PetitPotam)
- [Wh04m1001: DFSCoerce](https://github.com/Wh04m1001/DFSCoerce)
- [p0dalirius: Coercer](https://github.com/p0dalirius/Coercer)
- [ATT&CK T1187: Forced Authentication](https://attack.mitre.org/techniques/T1187/)
