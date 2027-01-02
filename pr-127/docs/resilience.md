# Detection resilience

> Block a technique where a control exists, keep the rule as the check that the control still holds, and tell a blocked attempt from a success and a disabled control.

Source: https://detection.studio/docs/resilience

Keep the detection rule even after you've blocked a technique. If the rule matches on a host where you expected a preventive control to stop the activity, you'll want to know whether that control failed or someone turned it off.

For each technique below, check the setting that blocks it against your record of where it's enforced.

## Outcomes behind a control

Before you respond, check which of these three signals the host sent. A blocked attempt calls for a different response from a failure of the control itself.

| Outcome | Signal | Example |
| --- | --- | --- |
| Prevention worked | The control's own block event | Defender event 5013, CodeIntegrity events 3077 and 3023 |
| The activity succeeded | The detection rule matches | The Office child process rule on a host where the ASR rule only audits |
| The control was disabled | A configuration change, or the enforcement check below | The driver blocklist registry value set to `0` |

A blocked attempt still shows intent. The [Defender tampering](https://detection.studio/docs/deeper/defender-tampering#hunting-tips) page rates event 5013 at the same severity as a successful change. A successful match on a host where the control reads as enforced means a bypass or a rollback. The [last section](#enforcement-state-per-control) covers both.

## Controls next to rules

Each of these seven controls still leaves a rule with work to do. The linked technique pages source the controls and their limits.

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

<Flow :steps="[
  { label: 'reg.exe', kind: 'process', sub: 'blocklist value set to 0', code: true, accent: true },
  { label: 'Reboot', kind: 'action', sub: 'change takes effect', via: 'next boot' },
  { label: 'Driver load', kind: 'action', sub: 'no 3077 or 3023 block', via: 'attacker' },
  { label: 'Kernel access', kind: 'action', sub: 'EDR callbacks removed', via: 'driver' },
]" caption="The registry write is the one step before the driver load that leaves an event." />

An administrator account turns the vulnerable driver blocklist off with one registry value, the change applies after the next reboot, and SigmaHQ's rule matches the write before any driver loads.

```sigma live focus="7-10"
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

## Enforcement state per control

| Control | Enforced when | Read it from |
| --- | --- | --- |
| Office child process ASR rule | Action `1` (block) for `D4F940AB-401B-4EFC-AADC-AD5F3C50688A`, where `2` is audit | `Get-MpPreference` |
| Tamper protection | `IsTamperProtected` is `True` | `Get-MpComputerStatus` |
| Memory integrity | `SecurityServicesRunning` contains `2` | `Win32_DeviceGuard` |
| Driver blocklist | `VulnerableDriverBlocklistEnable` is not `0` | `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config` |
| IMDSv2 | `MetadataOptions.HttpTokens` is `required` | `aws ec2 describe-instances` |
| AES only, pre-authentication | No rows returned | `Get-ADUser` |

A host where a control reads as off produces no blocked-attempt events. Its rule is the only coverage left there. Run this on each Windows host, through Intune remediations or an endpoint detection and response (EDR) live response session, and count the hosts per column.

```powershell [Get-ControlState.ps1]
$asr  = Get-MpPreference
$i    = [array]::IndexOf($asr.AttackSurfaceReductionRules_Ids, 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A')
$dg   = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$bl   = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue
[pscustomobject]@{
  Host          = $env:COMPUTERNAME
  OfficeAsr     = if ($i -ge 0) { $asr.AttackSurfaceReductionRules_Actions[$i] } else { 'not set' }
  TamperProtect = (Get-MpComputerStatus).IsTamperProtected
  Hvci          = $dg.SecurityServicesRunning -contains 2
  Blocklist     = $bl.VulnerableDriverBlocklistEnable
} | ConvertTo-Json -Compress
```

Run the directory and cloud checks once, from an admin workstation with the ActiveDirectory module and from the AWS CLI. Every row returned is a service account, user or EC2 instance that the control does not cover.

```powershell
# Service accounts still allowing RC4 (0x4) or with no AES bits (0x18) set
Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties 'msDS-SupportedEncryptionTypes' |
  Where-Object { ($_.'msDS-SupportedEncryptionTypes' -band 0x4) -or -not ($_.'msDS-SupportedEncryptionTypes' -band 0x18) } |
  Select-Object SamAccountName, 'msDS-SupportedEncryptionTypes'

# Accounts with Kerberos pre-authentication turned off
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Select-Object SamAccountName
```

```bash
aws ec2 describe-instances \
  --query "Reservations[].Instances[?MetadataOptions.HttpTokens!='required'].[InstanceId]" \
  --output text
```

A control at 100% whose rule fired means a bypass or a rollback, and that alert outranks every other match of the rule. Rules behind a control stay quiet. They need [tests](https://detection.studio/docs/testing) to tell them apart from broken ones.

## References

- [SigmaHQ: Windows Vulnerable Driver Blocklist Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_vulnerable_driver_blocklist_disable.yml)
- [SigmaHQ: Microsoft Defender Tamper Protection Trigger](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_tamper_protection_trigger.yml)
- [Microsoft: Recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- [Microsoft: Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [Hacking the Cloud: Instance metadata service](https://github.com/Hacking-the-Cloud/hackingthe.cloud/blob/main/content/aws/general-knowledge/intro_metadata_service.md)
