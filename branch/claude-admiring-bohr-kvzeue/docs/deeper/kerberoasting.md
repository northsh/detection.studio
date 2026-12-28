# Kerberoasting

> Alert on RC4 service tickets for user service accounts, keyed on the service instead of the requester.

Source: https://detection.studio/docs/deeper/kerberoasting

> [!TIP] Page summary
> - Alert on event 4769 with `TicketEncryptionType` `0x17`, excluding services that end in `$` and `krbtgt`. Don't exclude on the requesting account.
> - Allow each legacy RC4 client in a [filter file](https://detection.studio/docs/filtering) by service name and source IP, then set AES on that account.
> - Plant a [honey SPN](https://detection.studio/docs/deeper/honeytokens) to catch roasts that ask for AES tickets.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Security 4769, on domain controllers](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) | A domain controller receives a request for a Kerberos service ticket, whether it grants or refuses it | [Audit](https://detection.studio/docs/sources/windows#audit-policy) "Kerberos Service Ticket Operations" for success |

## Event 4769 during a roast

Kerberoasting works because Kerberos lets any domain user request a service ticket for any account with an SPN. Part of that ticket is encrypted with the service account's password hash. The attacker takes the ticket home and cracks it offline, where a lockout policy cannot stop them. Cracking tools ask for RC4 (`0x17`) when they can. An RC4 key is an unsalted NT hash and cracks far faster than AES. You'll see it only in event 4769 on the domain controller, and these are the fields you'll read.

| Field | In a roast | Meaning |
| --- | --- | --- |
| `ServiceName` | `svc_sql` | The account whose password is at risk |
| `TargetUserName` | `jsmith@CONTOSO.COM` | The account that asked, in UPN form. A machine account when the attacker runs as SYSTEM |
| `TicketEncryptionType` | `0x17` | RC4. AES tickets are `0x11` and `0x12` |
| `Status` | `0x0` | A failed request returns no ticket to crack |
| `IpAddress` | `::ffff:198.51.100.40` | The client host |

Computer accounts and `krbtgt` have long random passwords that attackers don't bother cracking, so RC4 tickets for them are noise. The rule below for [T1558.003](https://attack.mitre.org/techniques/T1558/003/) tries to remove that machine noise, and it filters on the wrong field.

```sigma live exercise focus="6-13"
title: Kerberoasting with RC4 tickets
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_machine:
    TargetUserName|contains: '$@'
  condition: selection and not filter_machine
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker logged on as jsmith requests an RC4 ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user opens a share on a file server whose computer account still allows RC4", "EventID": 4769, "Status": "0x0", "ServiceName": "FS01$", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "A user renews an RC4 ticket-granting ticket with krbtgt", "EventID": 4769, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x60810010", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": true, "_note": "An attacker running as SYSTEM on WS05 requests an RC4 ticket for the backup service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_backup", "TargetUserName": "WS05$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.41"},
  {"_expect": false, "_note": "A user requests an AES ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"}
]
```

You'll see three events come out wrong. Two noise tickets alert, and you miss the roast run as SYSTEM. Before reading on, try to fix all three by changing which field the filter reads.

## Filter on the service

> [!SUCCESS]- Show the answer
> The noise comes from tickets for machine accounts. The account whose password is at risk is the service, so the exclusion belongs on `ServiceName`. Filtering the requester is worse than noisy. An attacker running as SYSTEM on a compromised host authenticates with the computer account, so a filter on `TargetUserName` hides the roast you most want to see. [SigmaHQ's Kerberoasting Activity rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml) excludes `$@` in `TargetUserName` as well, and you're better off dropping that part.
>
> Your domain probably has at least one legacy client that still needs RC4. Here it's an old ERP middleware host talking to `svc_erplegacy`. The filter file allows that service from that one host only. A roast of the same account from any other machine still alerts.

```sigma live focus="11-15"
title: Kerberoasting with RC4 tickets
id: f82e82a4-3f99-4218-918c-fb310f88a757
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_main_machine:
    ServiceName|endswith: '$'
  filter_main_krbtgt:
    ServiceName: krbtgt
  condition: selection and not 1 of filter_main_*
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker logged on as jsmith requests an RC4 ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user opens a share on a file server whose computer account still allows RC4", "EventID": 4769, "Status": "0x0", "ServiceName": "FS01$", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "A user renews an RC4 ticket-granting ticket with krbtgt", "EventID": 4769, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x60810010", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": true, "_note": "An attacker running as SYSTEM on WS05 requests an RC4 ticket for the backup service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_backup", "TargetUserName": "WS05$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.41"},
  {"_expect": false, "_note": "The ERP middleware host requests its usual RC4 ticket for the legacy ERP account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "ERPAPP01$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.60"},
  {"_expect": true, "_note": "An attacker requests an RC4 ticket for the legacy ERP account from a workstation", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"}
]
```
```yaml filter focus="8-11"
title: ERP middleware still uses RC4
logsource:
  product: windows
  service: security
filter:
  rules:
    - f82e82a4-3f99-4218-918c-fb310f88a757 # Kerberoasting with RC4 tickets
  selection:
    ServiceName: svc_erplegacy
    IpAddress: '::ffff:192.0.2.60'
  condition: not selection
```

You should look at the `esql@ecs_windows` tab before you deploy, as `ServiceName` becomes `service.name` there while the other fields stay under `winlog.event_data`. Confirm both against your own index.

## Severity and the AES gap

You should run this rule at `medium`, and treat every filter entry as a ticket to fix the account. Set `msDS-SupportedEncryptionTypes` to AES only, rotate the password, and delete the filter line.

The rule has one gap you cannot tune away. A roast that asks for AES tickets looks like normal traffic. Dropping the encryption condition would alert on every service ticket in the domain. A [honey SPN](https://detection.studio/docs/deeper/honeytokens) covers that case with no threshold at all, because legitimate users have no reason to request its ticket, so deploy both.

Accounts with Kerberos preauthentication turned off leak a crackable hash with no service ticket at all, through event 4768 instead of 4769.

- [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting): The variant for accounts without pre-authentication.

## Hunting tips

Leave `TicketOptions` out of the rule. TrustedSec's write-up on Orpheus describes Kerberoast detections that keyed on one Ticket Options value, and Orpheus wraps Impacket's `GetUserSPNs.py` so the operator can set any KDC option flag and switch between RC4 and AES-256. The rule above reads only the status, the encryption type and the service, so Orpheus gets past it only by asking for AES, and the honey SPN covers that.

Rubeus chooses its targets around this rule. Its README says `/rc4opsec` filters out AES-enabled accounts, and `/usetgtdeleg` "requests RC4 for AES accounts". Every RC4-only account in your filter file is the account an operator using `/rc4opsec` roasts, so setting AES on it beats any exclusion. `/nopreauth` roasts through an account without Kerberos preauthentication by sending AS-REQs, so you shouldn't count on a 4769 for it. Removing that flag from every account, as the [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting) page says, closes the path.

Domain controllers on Windows Server 2016 or later, with the January 2025 update, add three fields to events 4768 and 4769: the account's `msds-SupportedEncryptionTypes`, its available keys and the session encryption type. An RC4 ticket for a service whose available keys include AES is a client asking for a downgrade, the `/usetgtdeleg` case. It alerts with less noise than the plain RC4 rule. Windows updates from April 2026 on [change the domain controller's default](https://support.microsoft.com/kb/5073381) to AES for accounts with no `msds-SupportedEncryptionTypes` value, and the July 2026 updates remove the setting that rolls it back. Check which of your domain controllers have the update, as your RC4 baseline shrinks on each one that does.

## Prevention and testing

Move services to group Managed Service Accounts, where Windows generates and changes the password. For services that can't use one, set a random password of 25 characters or more and turn on AES for the account.

The [Atomic Red Team test](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) requests a ticket for every service principal name in the domain, as an ordinary user. This rule alerts only for the accounts that still answer with RC4, so the alerts you get are your list of accounts to fix.

```powershell
Invoke-AtomicTest T1558.003 -TestGuids 902f4ed2-1aba-4133-90f2-cff6d299d6da
```

## Recordings in Labs

| Atomic Red Team test | Rules matched |
| --- | --- |
| [Rubeus kerberoast](https://detection.studio/labs/replay?test=T1558.003-2) | 3, up to medium |
| [WinPwn - PowerSharpPack - Kerberoasting Using Rubeus](https://detection.studio/labs/replay?test=T1558.003-7) | 9, up to high |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Kerberoast ticket request detected](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-kerberoast%20ticket%20detected.yaml) | mdecrevoisier/SIGMA-detection-rules | Experimental. RC4 4769 plus a correlation that counts source IPs per service in 30 minutes. It also excludes `$@` requesters, the gap this page fixes |
| [Kerberos Network Traffic RC4 Ticket Encryption](https://github.com/SigmaHQ/sigma/blob/master/rules/network/zeek/zeek_susp_kerberos_rc4.yml) | SigmaHQ/sigma | The same RC4 test on Zeek `kerberos.log`, keyed on the service, for networks without DC event forwarding |
| [Suspicious modification of a user account SPN to enable Kerberoast attack](https://github.com/mdecrevoisier/SIGMA-detection-rules/blob/main/windows-active_directory/win-ad-spn%20modification%20of%20a%20user%20account%20%28Kerberoasting%29.yaml) | mdecrevoisier/SIGMA-detection-rules | Experimental. Event 5136 adding an SPN to a user, the setup step of targeted Kerberoasting |
| [HackTool - Rubeus Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_hktl_rubeus.yml) | SigmaHQ/sigma | Rubeus by PE metadata or arguments such as `kerberoast ` on the attacker's host |
| [Suspicious Kerberos Ticket Request via PowerShell Script - ScriptBlock](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/powershell/powershell_script/posh_ps_request_kerberos_ticket.yml) | SigmaHQ/sigma | Script blocks that request service tickets through the .NET `KerberosRequestorSecurityToken` class |
| [Potential SPN Enumeration Via Setspn.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_setspn_spn_enumeration.yml) | SigmaHQ/sigma | `setspn -q` listing SPNs before the roast |

## References

- [SigmaHQ: Kerberoasting Activity, Initial Query](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml)
- [SigmaHQ: Suspicious Kerberos RC4 Ticket Encryption](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml)
- [Microsoft: Event 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [ATT&CK T1558.003: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [Microsoft: Guidance to help mitigate Kerberoasting](https://www.microsoft.com/en-us/security/blog/2024/10/11/microsofts-guidance-to-help-mitigate-kerberoasting/)
- [Microsoft: Beyond RC4 for Windows authentication](https://www.microsoft.com/en-us/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/)
- [TrustedSec: The art of bypassing Kerberoast detections with Orpheus](https://trustedsec.com/blog/the-art-of-bypassing-kerberoast-detections-with-orpheus)
- [GhostPack: Rubeus](https://github.com/GhostPack/Rubeus)
