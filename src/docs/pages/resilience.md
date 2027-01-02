---
icon: shield
title: Detection resilience
description: Block a technique where a control exists, keep the rule as the check that the control still holds, and tell a blocked attempt from a success and a disabled control.
---

Even when you've put a preventive control in place, there's usually a good reason to keep the detection rule running alongside it. A machine might have missed a policy update, an administrator might have temporarily disabled the control, or the activity might have succeeded in circumstances you hadn't accounted for.

Suppose an Office application starts a child process on a laptop and your rule picks it up. If you open the policy console and see that the laptop belongs to a group where you've blocked Office from starting other programs, your first thought might be that someone found a way around the restriction.

Check the laptop first. Which policy had it received when the process started, and was the setting in audit mode or block mode?

## Outcomes behind a control

Notice what the rule matched in the second row. You can say that the child process started because you have a record of Windows creating it, whereas an event that records an attempt to change a setting leaves the outcome open.

| Outcome | Signal | Example |
| --- | --- | --- |
| Prevention worked | The control's own block event | Defender event 5013, CodeIntegrity events 3077 and 3023 |
| The activity succeeded | The detection rule matches | The Office child process rule on a host where the ASR rule only audits |
| The control was disabled | A configuration change, or the enforcement check below | The driver blocklist registry value set to `0` |

Defender event 5013 tells you that tamper protection blocked an attempted change. You may still want to investigate who tried to make it, which is why the [Defender tampering](/docs/deeper/defender-tampering#hunting-tips) page rates that event as highly as a successful change.

If the activity did succeed, check the policy on the host at the time. The [last section](#enforcement-state-per-control) shows how to check enforcement before you investigate a possible rollback or bypass.

## Controls next to rules

For each of the seven controls below, compare what the setting prevents with what the rule can still tell you. Follow the linked technique pages for the conditions under which each control works and where its protection ends.

| Technique | Control that blocks it | Rule that still matters |
| --- | --- | --- |
| [Office child processes](/docs/deeper/office-child-processes#severity-and-blocking) | Defender attack surface reduction rule "Block all Office applications from creating child processes" | The child process rule, which checks the block is still on and covers hosts where the rule only audits |
| [Vulnerable driver loads](/docs/deeper/byovd#severity-and-prevention) | Microsoft's vulnerable driver blocklist with memory integrity (HVCI) | The hash and writable-path rule for drivers missing from the blocklist, and CodeIntegrity events 3077 and 3023 for a blocked load |
| [Defender tampering](/docs/deeper/defender-tampering#hunting-tips) | Tenant-wide tamper protection | Event 5013, a change tamper protection blocked, at the same severity as a successful change |
| [Instance metadata credentials](/docs/deeper/metadata-credentials#ssrf-in-web-server-logs) | IMDSv2 enforced on AWS | The command-line rule, since IMDSv2 does nothing against a shell on the instance |
| [MFA push fatigue](/docs/deeper/mfa-fatigue#hunting-tips) | Number matching in Okta Verify | Wrong-number answers, `OV_WITH_CHALLENGE_RESPONSE_INVALID` |
| [Kerberoasting](/docs/deeper/kerberoasting#severity-and-the-aes-gap) | AES only in `msDS-SupportedEncryptionTypes` on service accounts | The RC4 rule for accounts not yet moved, and a [honey SPN](/docs/deeper/honeytokens) for AES roasts |
| [AS-REP roasting](/docs/deeper/asrep-roasting#turning-the-flag-on-first) | No accounts with pre-authentication turned off | Event 4738 with `%%2096`, someone turning it off again |

## The control turned off

Notice the reboot in the diagram. Between the change to the blocklist and the moment it takes effect, you have an opportunity to investigate why someone wants the machine to accept a driver it would otherwise block.

<Flow :steps="[
  { label: 'reg.exe', kind: 'process', sub: 'blocklist value set to 0', code: true, accent: true },
  { label: 'Reboot', kind: 'action', sub: 'change takes effect', via: 'next boot' },
  { label: 'Driver load', kind: 'action', sub: 'no 3077 or 3023 block', via: 'attacker' },
  { label: 'Kernel access', kind: 'action', sub: 'EDR callbacks removed', via: 'driver' },
]" caption="The registry write is the one step before the driver load that leaves an event." />

Someone using an administrator account has changed the registry value that disables the vulnerable driver blocklist. Compare the values in the test events below to see which write SigmaHQ's rule picks up. To find out whether the host restarted or loaded a driver, look for those events separately.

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

An assignment in a policy console tells you which machines should have received a setting. To check what reached them, compare the value on each machine with the evidence in the middle column.

| Control | Enforced when | Read it from |
| --- | --- | --- |
| Office child process ASR rule | Action `1` (block) for `D4F940AB-401B-4EFC-AADC-AD5F3C50688A`, where `2` is audit | `Get-MpPreference` |
| Tamper protection | `IsTamperProtected` is `True` | `Get-MpComputerStatus` |
| Memory integrity | `SecurityServicesRunning` contains `2` | `Win32_DeviceGuard` |
| Driver blocklist | `VulnerableDriverBlocklistEnable` is not `0` | `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config` |
| IMDSv2 | `MetadataOptions.HttpTokens` is `required` | `aws ec2 describe-instances` |
| AES only, pre-authentication | No rows returned | `Get-ADUser` |

Suppose you check a week's worth of events and find that the host hasn't blocked a single attempt. Perhaps there was nothing to block. You'd see much the same thing if the control were switched off. An alert from the rule might then be your first indication that the activity took place.

To find out which Windows hosts are in that position, run the check below on each one through Intune remediations or an endpoint detection and response (EDR) live response session. Count the hosts in each column so you can see which controls still have gaps.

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

Run the directory and cloud checks once, from an admin workstation with the ActiveDirectory module and from the AWS CLI. For each service account, user or EC2 instance returned, check whether the control applies, including any defaults the object inherits.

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

Even a report showing 100% enforcement describes a particular moment. If the last check ran on Monday morning and someone changed the policy that afternoon, the report tells you very little about the protection in place when the rule matched an event on Tuesday.

Give priority to a confirmed success on a machine where the control should have blocked it. Once you've established what was running at the time, you can investigate whether someone rolled the policy back or found a way around it.

Where prevention works, you may go months without seeing a match on a rule that looks for success. Keep running its [tests](/docs/testing) so you can tell whether it would still recognise the activity if it did happen.

## References

- [SigmaHQ: Windows Vulnerable Driver Blocklist Disabled](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_vulnerable_driver_blocklist_disable.yml)
- [SigmaHQ: Microsoft Defender Tamper Protection Trigger](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_tamper_protection_trigger.yml)
- [Microsoft: Recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- [Microsoft: Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [Hacking the Cloud: Instance metadata service](https://github.com/Hacking-the-Cloud/hackingthe.cloud/blob/main/content/aws/general-knowledge/intro_metadata_service.md)
