# Malicious inbox rules

> Catch Microsoft 365 inbox rules and mailbox forwarding that hide or copy mail after a business email compromise, from the unified audit log.

Source: https://detection.studio/docs/deeper/inbox-rules

> [!TIP] Page summary
> - Alert on `New-InboxRule` and `Set-InboxRule` when the rule deletes, forwards or redirects mail, or moves it to a folder users rarely open, such as RSS Feeds, Conversation History or Archive.
> - Alert on `Set-Mailbox` with `ForwardingSmtpAddress` or `ForwardingAddress`, and allow your offboarding automation by account in a [filter file](https://detection.studio/docs/filtering).
> - Key the rule on what the inbox rule does, and drop keyword lists such as "invoice" and "payment". An attacker can match on the sender's domain instead, as in the case below.

Once an attacker holds a mailbox, they want two things from it. They want to read the finance threads, and they want the real supplier's replies and the "did you send this?" warnings kept out of the victim's sight. An inbox rule does both. It runs server-side in Exchange Online, so it keeps working after you reset the password and revoke the attacker's sessions. ATT&CK files it under [T1564.008 Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/) and the forwarding variant under [T1114.003](https://attack.mitre.org/techniques/T1114/003/).

> [!FIELD] Microsoft Threat Intelligence, 2022
> In an adversary-in-the-middle phishing campaign, the attacker started payment fraud as little as five minutes after stealing the session cookie. They created an inbox rule that moved every message from the fraud target's domain to Archive and marked it as read. They added domains to the rule as they found new targets.

The rule in that case had no finance keyword in it. It matched the sender's address. Rules built on keyword lists, such as Red Canary's finance words or the warning words in Sentinel's [Malicious Inbox Rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20365/Analytic%20Rules/Malicious_Inbox_Rule.yaml), would miss it, as the domain is the only condition in the attacker's rule. The sign-in side of the same intrusion belongs to [device code phishing](https://detection.studio/docs/deeper/device-code-phishing) and [MFA fatigue](https://detection.studio/docs/deeper/mfa-fatigue), and app-based mailbox access to [illicit OAuth consent](https://detection.studio/docs/deeper/oauth-consent).

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Microsoft 365 unified audit log](https://detection.studio/docs/sources/microsoft-365#unified-audit-log) | A user or admin completes an audited action in Exchange, SharePoint, OneDrive, Teams or another Microsoft 365 service | The Office 365 Management Activity API, or your SIEM's Microsoft 365 connector |

## Inbox rules in the audit log

Exchange Online writes rule changes made in Outlook on the web or with the Exchange cmdlets to the unified audit log as `ExchangeAdmin` records (`RecordType` 1). The cmdlet's arguments go into `Parameters`, a list of `Name` and `Value` pairs. Splunk's [attack data](https://github.com/splunk/attack_data) has a real one, which moves mail to RSS Subscriptions, marks it read and stops processing other rules.

| `Parameters` name | Example value | Meaning |
| --- | --- | --- |
| `Name` | `prcdnt.` | The rule's display name |
| `SubjectOrBodyContainsWords` | `ncid` | The condition |
| `MoveToFolder` | `RSS Subscriptions` | Where matching mail goes |
| `MarkAsRead` | `True` | Hides the unread count |
| `StopProcessingRules` | `True` | Skips the user's own rules |

`ClientIP` carries the source address with a port, and `AppPoolName` tells you which front end took the request (`MSExchangeOWAAppPool` for Outlook on the web).

<Screenshot src="https://detection.studio/images/docs/inbox-rules/rule-editor.png" alt="A web mail rule editor showing a rule named with a single dot that moves mail containing invoice or payment to RSS Feeds, marks it as read and stops processing more rules" caption="This is the first attacker event in the test data below, as the mailbox owner would see it. The dot name (1) reads as blank in the rules list, and RSS Feeds (2) with Mark as read (3) keep the mail out of the inbox and off the unread count. Each setting becomes one Parameters pair in the audit record." />

## Common rule failures

The rule below copies the idea behind many shared detections. It looks for new rules that mention finance words, which reads well and fits the business email compromise (BEC) story. The live block runs it against six events shaped like real audit records.

```sigma live exercise focus="6-13"
title: Inbox rule with finance keywords
logsource:
  product: m365
  service: audit
detection:
  selection:
    Operation: New-InboxRule
    Parameters.Value|contains:
      - invoice
      - payment
      - payroll
      - wire transfer
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker hides invoice and payment threads in RSS Feeds", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26386", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment"}, {"Name": "MoveToFolder", "Value": "RSS Feeds"}, {"Name": "MarkAsRead", "Value": "True"}, {"Name": "StopProcessingRules", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker archives and marks read all mail from the supplier they are defrauding", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26390", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": ".."}, {"Name": "FromAddressContainsWords", "Value": "fabrikam.com"}, {"Name": "MoveToFolder", "Value": "Archive"}, {"Name": "MarkAsRead", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker edits the user's existing rule to delete warnings from colleagues", "Operation": "Set-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26401", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "Newsletters"}, {"Name": "SubjectOrBodyContainsWords", "Value": "hacked;phishing;did you send"}, {"Name": "DeleteMessage", "Value": "True"}]},
  {"_expect": false, "_note": "A finance clerk files supplier invoices in an Accounts Payable folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "bob@contoso.com", "ClientIP": "192.0.2.10:51234", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Supplier invoices"}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice"}, {"Name": "MoveToFolder", "Value": "Accounts Payable"}]},
  {"_expect": false, "_note": "A user files newsletters in their own folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "carol@contoso.com", "ClientIP": "192.0.2.11:49822", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Newsletters"}, {"Name": "FromAddressContainsWords", "Value": "news.example.com"}, {"Name": "MoveToFolder", "Value": "Newsletters"}]},
  {"_expect": true, "_note": "An attacker forwards the whole mailbox to an outside address and keeps a copy in place", "Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26412", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "alice@contoso.com"}, {"Name": "ForwardingSmtpAddress", "Value": "smtp:alice.payments@example.net"}, {"Name": "DeliverToMailboxAndForward", "Value": "True"}]}
]
```
```yaml pipeline target="splunk"
name: Splunk Office 365 add-on JSON paths
priority: 100
transformations:
  - id: splunk_json_arrays
    type: field_name_mapping
    mapping:
      Parameters.Name: Parameters{}.Name
      Parameters.Value: Parameters{}.Value
```

The rule catches the textbook RSS Feeds rule and pages the finance clerk, and it misses three attacks. Before reading on, try to rewrite the selection so it catches the archive rule, the edited rule and the forwarding, and stays quiet for the clerk.

## How to fix it

> [!SUCCESS]- Show the answer
> The finance words describe the attacker's interest, and the actions describe the attack. The fixed rule ignores the condition and looks at what the rule does with the mail. It matches rules that delete, forward or redirect mail, or move it to a folder the user won't open. It covers `Set-InboxRule` as well, since editing a rule the user already trusts draws less attention than adding one, and it adds mailbox-level forwarding through `Set-Mailbox`.

```sigma live focus="7-30"
title: Inbox rule or mailbox forwarding that hides or exports mail
id: 8e2d4c71-5b3a-4f09-9c6e-1a7f3d2b8e54
logsource:
  product: m365
  service: audit
detection:
  selection_rule:
    Operation:
      - New-InboxRule
      - Set-InboxRule
  selection_rule_action:
    Parameters.Name:
      - DeleteMessage
      - SoftDeleteMessage
      - ForwardTo
      - ForwardAsAttachmentTo
      - RedirectTo
  selection_rule_folder:
    Parameters.Value:
      - RSS Feeds
      - RSS Subscriptions
      - Conversation History
      - Archive
      - Junk Email
      - Deleted Items
  selection_mailbox:
    Operation: Set-Mailbox
    Parameters.Name:
      - ForwardingSmtpAddress
      - ForwardingAddress
  condition: (selection_rule and 1 of selection_rule_*) or selection_mailbox
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker hides invoice and payment threads in RSS Feeds", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26386", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment"}, {"Name": "MoveToFolder", "Value": "RSS Feeds"}, {"Name": "MarkAsRead", "Value": "True"}, {"Name": "StopProcessingRules", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker archives and marks read all mail from the supplier they are defrauding", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26390", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": ".."}, {"Name": "FromAddressContainsWords", "Value": "fabrikam.com"}, {"Name": "MoveToFolder", "Value": "Archive"}, {"Name": "MarkAsRead", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker edits the user's existing rule to delete warnings from colleagues", "Operation": "Set-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26401", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "Newsletters"}, {"Name": "SubjectOrBodyContainsWords", "Value": "hacked;phishing;did you send"}, {"Name": "DeleteMessage", "Value": "True"}]},
  {"_expect": false, "_note": "A finance clerk files supplier invoices in an Accounts Payable folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "bob@contoso.com", "ClientIP": "192.0.2.10:51234", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Supplier invoices"}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice"}, {"Name": "MoveToFolder", "Value": "Accounts Payable"}]},
  {"_expect": false, "_note": "A user files newsletters in their own folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "carol@contoso.com", "ClientIP": "192.0.2.11:49822", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Newsletters"}, {"Name": "FromAddressContainsWords", "Value": "news.example.com"}, {"Name": "MoveToFolder", "Value": "Newsletters"}]},
  {"_expect": true, "_note": "An attacker forwards the whole mailbox to an outside address and keeps a copy in place", "Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26412", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "alice@contoso.com"}, {"Name": "ForwardingSmtpAddress", "Value": "smtp:alice.payments@example.net"}, {"Name": "DeliverToMailboxAndForward", "Value": "True"}]},
  {"_expect": false, "_note": "The offboarding account forwards a leaver's mailbox to their manager", "Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "svc-offboarding@contoso.com", "ClientIP": "192.0.2.20:443", "AppPoolName": "", "Parameters": [{"Name": "Identity", "Value": "dave@contoso.com"}, {"Name": "ForwardingAddress", "Value": "erin@contoso.com"}]}
]
```
```yaml pipeline target="splunk"
name: Splunk Office 365 add-on JSON paths
priority: 100
transformations:
  - id: splunk_json_arrays
    type: field_name_mapping
    mapping:
      Parameters.Name: Parameters{}.Name
      Parameters.Value: Parameters{}.Value
```
```yaml filter focus="8-10"
title: Mailbox forwarding by the offboarding automation
logsource:
  product: m365
  service: audit
filter:
  rules:
    - 8e2d4c71-5b3a-4f09-9c6e-1a7f3d2b8e54 # Inbox rule or mailbox forwarding that hides or exports mail
  offboarding:
    Operation: Set-Mailbox
    UserId: svc-offboarding@contoso.com
  condition: not offboarding
```

The filter allows `Set-Mailbox` from the offboarding account only. Inbox rules created by that account still alert, so a stolen service account can't hide behind its own exception. `Parameters.Name` and `Parameters.Value` are matched independently, so "Archive" in any parameter counts, a rule named "Archive" included. Accept that as noise. Tying a name to its value needs a different query in each SIEM. The Splunk tab maps the paths to the add-on's `Parameters{}.Name` form through the page pipeline, and other SIEMs need their own mapping for the same array.

## Hunting tips

- Score the rule name. Attackers pick names that look empty in the rules list, such as `.`, `..` or a single letter, and Micah Babinski's [Sigma version of Red Canary's guidance](https://github.com/mbabinski/Sigma-Rules/blob/main/2024_RedCanary_ThreatDetectionReport/technique_email_forwarding_rule_suspicious_names.yml) matches those. Combine it with `StopProcessingRules` set to `True` as a [weak signal](https://detection.studio/docs/correlation#chaining-weak-signals) and let the two add up.
- Join on `ClientIP`. A rule created from an address the user signed in from for the first time that day, minutes after the sign-in, is the Microsoft case above. The port suffix on `ClientIP` breaks a plain join, so strip it first.
- Check the Outlook desktop client. [Microsoft's audit reference](https://learn.microsoft.com/en-us/purview/audit-log-activities) logs inbox rules changed there as `UpdateInboxRules`, and SigmaHQ's [forwarding hunt](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/cloud/m365/audit/microsoft365_susp_email_forwarding_activity.yml) matches that operation too. Test one rule in your own tenant to see where the forwarding address appears.
- Expect an empty `Value` when an admin clears forwarding. Splunk's [mailbox forwarding detection](https://github.com/splunk/security_content/blob/develop/detections/cloud/o365_mailbox_email_forwarding_enabled.yml) drops events whose forwarding address is blank for that reason.
- Look one level up. An attacker with admin rights can forward mail with a transport rule (`New-TransportRule`) that no inbox rule query sees, and Splunk ships a [separate detection](https://github.com/splunk/security_content/blob/develop/detections/cloud/o365_new_forwarding_mailflow_rule_created.yml) for it.
- Sweep for hidden rules after an incident. Compass Security showed in 2018 that blanking a rule's MAPI properties hides it from Outlook and Exchange admin tools while it keeps running, and later write-ups report that `Get-InboxRule -IncludeHidden` now lists such rules. Run that sweep on every mailbox the attacker touched.

## Prevention and testing

Block external auto-forwarding in the outbound spam policy, and set it to Off explicitly. The default, "Automatic - System-controlled", [has meant Off since 2021](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding) for new organizations and for those that weren't using it, but a tenant that was already forwarding under that value can still have forwarding on. An explicit Off also makes a later change show up as a policy edit you can alert on.

Test with a rule in a mailbox you own. It deletes only messages whose subject holds a phrase you won't receive, and the condition matches on `DeleteMessage`.

```powershell
Connect-ExchangeOnline
$rule = @{ Mailbox = 'sigma-test@contoso.com'; Name = 'sigma-test' }
New-InboxRule @rule -SubjectContainsWords 'sigma-test-7f3a' -DeleteMessage $true
Remove-InboxRule -Mailbox $rule.Mailbox -Identity $rule.Name -Confirm:$false
```

The audit log can take an hour or more to deliver the event, so give the test that long before you call it a miss.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Mail Forwarding/Redirecting Activity In O365](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/cloud/m365/audit/microsoft365_susp_email_forwarding_activity.yml) | SigmaHQ/sigma | Forwarding through `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules` and `Set-Mailbox`, as a hunt |
| [Inbox Rules Creation Or Update Activity in O365](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/cloud/m365/audit/microsoft365_susp_inbox_rule_creation_or_update_activity.yml) | SigmaHQ/sigma | Rules that delete, mark read or move mail (experimental, a hunt) |
| [Suspicious Inbox Forwarding Identity Protection](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_inbox_forwarding_rule.yml) | SigmaHQ/sigma | Entra ID Protection's `suspiciousInboxForwarding` risk detection |
| [Email Forwarding Rule - Suspicious Folders](https://github.com/mbabinski/Sigma-Rules/blob/main/2024_RedCanary_ThreatDetectionReport/technique_email_forwarding_rule_suspicious_folders.yml) | mbabinski/Sigma-Rules | Moves to RSS Feeds, RSS Subscriptions, Archive or Conversation History (experimental) |
| [Email Forwarding Rule - Suspicious Rule Names](https://github.com/mbabinski/Sigma-Rules/blob/main/2024_RedCanary_ThreatDetectionReport/technique_email_forwarding_rule_suspicious_names.yml) | mbabinski/Sigma-Rules | One-character and dot-only rule names (experimental) |
| [Email Forwarding Rule - Suspicious Forwarding Criteria](https://github.com/mbabinski/Sigma-Rules/blob/main/2024_RedCanary_ThreatDetectionReport/technique_email_forwarding_rule_suspicious_criteria.yml) | mbabinski/Sigma-Rules | Finance and login keywords in the rule, the approach this page argues against as a sole rule (experimental) |
| [Mail Forwarding/Redirecting Activity Via ExchangePowerShell Cmdlet](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/powershell/powershell_script/posh_ps_email_forwarding_activity.yml) | SigmaHQ/sigma | The same cmdlets in PowerShell script block logs on an admin host (experimental) |

## References

- [Microsoft Threat Intelligence: From cookie theft to BEC](https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/)
- [Splunk: O365 Email New Inbox Rule Created](https://github.com/splunk/security_content/blob/develop/detections/cloud/o365_email_new_inbox_rule_created.yml)
- [Microsoft Sentinel: Malicious Inbox Rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20365/Analytic%20Rules/Malicious_Inbox_Rule.yaml)
- [Compass Security: Hidden inbox rules in Microsoft Exchange](https://blog.compass-security.com/2018/09/hidden-inbox-rules-in-microsoft-exchange/)
- [Microsoft: Control automatic external email forwarding](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding)
- [ATT&CK T1564.008: Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/)
