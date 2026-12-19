# Prevent where you can

> Block a technique outright where a control exists, and keep the rule as the check that the control still holds.

Source: https://detection.studio/docs/principles/prevention

If a setting can block a technique outright, turn it on before you tune a rule for it. Keep the rule afterwards for the hosts the control misses, the bypasses and the day someone turns it off. A match then means the control failed.

> [!TIP] Do this
> 1. For every technique you write a rule for, ask whether a setting, a policy or a configuration change blocks it.
> 2. Ship the control, and keep the rule at the same severity.
> 3. Add a rule for the control being turned off, and one for the control blocking an attempt, where the product logs it.

## Controls next to rules

Each row comes from a technique page, where the control and its limits are sourced.

| Technique | Control that blocks it | Rule that still matters |
| --- | --- | --- |
| [Office child processes](https://detection.studio/docs/deeper/office-child-processes#severity-and-blocking) | Defender attack surface reduction rule "Block all Office applications from creating child processes" | The child process rule, which checks the block is still on and covers hosts where the rule only audits |
| [Vulnerable driver loads](https://detection.studio/docs/deeper/byovd#severity-and-prevention) | Microsoft's vulnerable driver blocklist with memory integrity (HVCI) | The hash and writable-path rule for drivers missing from the blocklist, and CodeIntegrity events 3077 and 3023 for a blocked load |
| [Defender tampering](https://detection.studio/docs/deeper/defender-tampering#hunting-tips) | Tenant-wide tamper protection | Event 5013, a change tamper protection blocked, at the same severity as a successful change |
| [Instance metadata credentials](https://detection.studio/docs/deeper/metadata-credentials#ssrf-in-web-server-logs) | IMDSv2 enforced on AWS | The command-line rule, since IMDSv2 does nothing against a shell on the instance |
| [MFA push fatigue](https://detection.studio/docs/deeper/mfa-fatigue#hunting-tips) | Number matching in Okta Verify | Wrong-number answers, `OV_WITH_CHALLENGE_RESPONSE_INVALID` |
| [Kerberoasting](https://detection.studio/docs/deeper/kerberoasting#severity-and-the-aes-gap) | AES only in `msDS-SupportedEncryptionTypes` on service accounts | The RC4 rule for accounts not yet moved, and a [honey SPN](https://detection.studio/docs/deeper/honeytokens) for AES roasts |
| [AS-REP roasting](https://detection.studio/docs/deeper/asrep-roasting#turning-the-flag-on-first) | No accounts with pre-authentication turned off | Event 4738 with `%%2096`, someone turning it off again |

## The control turned off

A control has its own off switch, and an attacker with administrator rights uses it first. The vulnerable driver blocklist is one registry value, and SigmaHQ's rule catches it being set to zero.

```sigma live targets="splunk,esql@ecs_windows,kusto@microsoft_xdr" focus="7-10"
title: Windows Vulnerable Driver Blocklist Disabled
id: d526c60a-e236-4011-b165-831ffa52ab70
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith: '\Control\CI\Config\VulnerableDriverBlocklistEnable'
    Details: 'DWORD (0x00000000)'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "An attacker turns the blocklist off before loading a driver after the next reboot", "TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\CI\\Config\\VulnerableDriverBlocklistEnable", "Details": "DWORD (0x00000000)", "Image": "C:\\Windows\\System32\\reg.exe"},
  {"_expect": false, "_note": "A build script turns the blocklist on", "TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\CI\\Config\\VulnerableDriverBlocklistEnable", "Details": "DWORD (0x00000001)", "Image": "C:\\Windows\\System32\\reg.exe"}
]
```

SigmaHQ's description notes the change only takes effect after a reboot. The driver rule sees nothing until the attacker loads a driver, so this rule warns you before the blocklist is gone.

## The check your team runs

Each quarter, list every control in the table with the share of hosts or accounts where it is enforced, and pair it with its rules. A control at 100% with a rule that fired means a bypass or a rollback, and that alert outranks any other match of the rule. Rules for blocked techniques still need [tests](https://detection.studio/docs/principles/testing), as a quiet rule behind a control looks identical to a broken one.

Collect the control's own logs too, such as the Defender operational log for 5013 and CodeIntegrity for 3077, and on a managed platform check that the policy reports enforcement per host.

## References

- [SigmaHQ: Windows Vulnerable Driver Blocklist Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_vulnerable_driver_blocklist_disable.yml)
- [SigmaHQ: Microsoft Defender Tamper Protection Trigger](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_tamper_protection_trigger.yml)
- [Microsoft: Recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- [Hacking the Cloud: Instance metadata service](https://github.com/Hacking-the-Cloud/hackingthe.cloud/blob/main/content/aws/general-knowledge/intro_metadata_service.md)
