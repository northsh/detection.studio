# Microsoft 365

> The user and admin actions that Microsoft 365 writes to the unified audit log, the Exchange mailbox events inside it, and the settings and delays that leave gaps.

Source: https://detection.studio/docs/sources/microsoft-365

To investigate a mailbox change, start with the Microsoft 365 unified audit log and check which mailbox actions Exchange was configured to record. Exchange, SharePoint, Teams and other services write user and admin actions to that log. You can search it in Purview or collect it in your SIEM through the Office 365 Management Activity API.

Which actions you see and how long they take to arrive depend on the service. For sign-ins and directory changes, start with the [Microsoft Entra ID](https://detection.studio/docs/sources/entra-id) logs.

## Unified audit log

| Property | Detail |
| --- | --- |
| Written when | A user or admin completes an audited action in Exchange, SharePoint, OneDrive, Teams or another Microsoft 365 service |
| Not written when | `UnifiedAuditLogIngestionEnabled` is `False` in the tenant |
| Setting | On by default. Check it with `Get-AdminAuditLogConfig` in Exchange Online PowerShell, as the same command in Security & Compliance PowerShell returns `False` even when auditing is on |

Allow for a delay when you schedule a search. Records from Exchange, SharePoint, OneDrive and Teams typically take 60 to 90 minutes to become searchable, and Microsoft commits to no maximum. The Management Activity API can deliver batches out of order. Use the delay you measure to set the look-back for each rule, as [Late events](https://detection.studio/docs/time#late-events) describes.

`ResultStatus` changes meaning with the workload. Exchange admin records hold `True` or `False`. On an Entra sign-in record, `Succeeded` means that the HTTP request worked, so a rule for failed logons has to read `LogonError` instead.

Rules that read it: [Malicious inbox rules](https://detection.studio/docs/deeper/inbox-rules).

## Exchange mailbox and admin events

| Property | Detail |
| --- | --- |
| Written when | An owner, delegate or admin performs an audited mailbox action, or someone runs a cmdlet that changes Exchange Online |
| Not written when | The account has an audit bypass, the action is missing from the mailbox's customized audit list, or the cmdlet starts with `Get-`, `Search-` or `Test-` |
| Setting | On by default unless `AuditDisabled` is `True` in `Get-OrganizationConfig`. `MailItemsAccessed` is on by default for users with an E3 or E5 license |
| Volume | `MailItemsAccessed` is aggregated, so its record count is lower than the number of messages read |

`MailItemsAccessed` records single messages as `Bind` and whole folders as `Sync`. A `Bind` record covers messages opened within two minutes, with the total in `OperationCount`, and a `Sync` record names a folder that desktop Outlook downloaded, so treat every message in it as read. Repeats within an hour are dropped. A threshold rule should count the distinct mailboxes that one app touched instead of the records.

A mailbox that passes 1,000 `MailItemsAccessed` records in 24 hours stops logging `Bind` for the next 24, according to Microsoft's [training module](https://learn.microsoft.com/en-us/training/modules/investigate-threats-using-audit-in-microsoft-365-defender-microsoft-purview-premium/5-investigate-compromised-email-accounts). The record is marked `IsThrottled`. The current investigation guide omits that limit.

Outlook on the web and PowerShell create inbox rules as `New-InboxRule`, with the settings in `Parameters`. Outlook desktop writes `UpdateInboxRules` for a rule created, changed or removed.

Rules that read it: [Midnight Blizzard OAuth abuse](https://detection.studio/docs/advanced/midnight-blizzard).

## References

- [Microsoft: Search the audit log](https://learn.microsoft.com/en-us/purview/audit-search)
- [Microsoft: Audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities)
- [Microsoft: Manage mailbox auditing](https://learn.microsoft.com/en-us/purview/audit-mailboxes)
- [Microsoft: Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts)
- [Microsoft: Audit log scenarios for inbox rules and forwarding](https://learn.microsoft.com/en-us/purview/audit-troubleshooting-scenarios)
- [Microsoft: Office 365 Management Activity API reference](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference)
- [Microsoft: Office 365 Management Activity API schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)
