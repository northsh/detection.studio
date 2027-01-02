---
icon: shield
title: Illicit OAuth consent
description: Catch a user granting a phishing app mail and file access in Entra ID, from the Consent to application audit event.
badges: ["T1528", "azure / auditlogs", "Sentinel", "pipelines"]
attack: ["T1528", "T1566.002"]
---

> [!TIP] Page summary
> - Alert on `Consent to application` events in the Entra ID audit log where the granted scopes include mail, file or mailbox settings access.
> - Match the scopes inside `TargetResources`, where Entra ID keeps them. SigmaHQ's top-level `ConsentContext.IsAdminConsent` field does not exist in Sentinel's `AuditLogs` table.
> - Turn off user consent for apps from unverified publishers. It blocks the usual phishing app and cuts this rule's alerts.

A user can sign in on Microsoft's own page, pass MFA and still give someone else access to their mailbox. The decision comes at the consent prompt.

In a consent phishing campaign, the link takes the user to Microsoft's sign-in page for a multi-tenant app with a name like "Document Viewer". The attacker who registered it asks for `Mail.Read`, `Files.ReadWrite.All` and `offline_access`. If the user clicks Accept, the app can get a refresh token that may let it keep reading mail after a password reset.

Microsoft and Proofpoint have both documented campaigns like this. ATT&CK lists the token theft under [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/). To find the grant, follow the user's decision into the audit log. The sign-in can look routine even when the app has gained access to sensitive files.

<Screenshot src="/images/docs/oauth-consent/consent-prompt.png" alt="A consent prompt on login.microsoftonline.com for an unverified app called Document Viewer, asking amira.haddad@contoso.com to grant Mail.Read, Files.ReadWrite.All, offline_access and User.Read" caption="The unverified label at pin 1 is what the verified publishers consent setting checks. The scopes at pin 2 match the scope parameter in the URL, and Entra ID writes them to ConsentAction.Permissions when your user clicks Accept." />


Look for an Entra ID audit event with `OperationName` set to `Consent to application`. Each grant has its own event, but the permissions you need to assess it are tucked inside `TargetResources[0].modifiedProperties` as name and value pairs. Compare those pairs with the fields your SIEM gives you.

| `modifiedProperties` name | Example value |
| --- | --- |
| `ConsentContext.IsAdminConsent` | `"False"` for a user's own consent |
| `ConsentAction.Permissions` | A string listing `Scope: Mail.Read Files.ReadWrite.All offline_access` |
| `TargetId.ServicePrincipalNames` | The app's ID and reply URLs |

## Logs to collect

<LogsToCollect />

## Copying the SigmaHQ rule

SigmaHQ's [End User Consent](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_end_user_consent.yml) matches `ConsentContext.IsAdminConsent: 'false'` as if it were a field of its own. Here it is against three events shaped like the rows in Sentinel's `AuditLogs` table. The page pipeline adds the table name for the Kusto tab.

```sigma live exercise targets="kusto,splunk,esql" focus="6-7"
title: End user consent to an application
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    ConsentContext.IsAdminConsent: 'false'
  condition: selection
level: low
```
```json events
[
  {"_expect": true, "_note": "Alice grants a phishing app mail and file access", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "alice@contoso.com", "ipAddress": "203.0.113.45"}}, "TargetResources": [{"displayName": "Document Viewer", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\"False\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\"[] => [[Scope: Mail.Read Files.ReadWrite.All offline_access User.Read]]\""}]}]},
  {"_expect": false, "_note": "Bob signs in to a calendar app that only reads his profile", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "bob@contoso.com", "ipAddress": "192.0.2.10"}}, "TargetResources": [{"displayName": "Contoso Calendar", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\"False\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\"[] => [[Scope: User.Read openid profile]]\""}]}]},
  {"_expect": false, "_note": "An administrator updates an app's reply URL", "OperationName": "Update application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Contoso Portal", "modifiedProperties": [{"displayName": "AppAddress", "newValue": "\"https://portal.contoso.com/signin\""}]}]}
]
```
```yaml pipeline target="kusto"
name: Entra ID audit logs in Sentinel
priority: 100
transformations:
  - id: auditlogs_flatten
    type: field_name_mapping
    mapping:
      TargetResources.modifiedProperties.newValue: TargetResources
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\n| where "
```

Nothing matches, the phishing consent included. The events have no field called `ConsentContext.IsAdminConsent`. SigmaHQ's rule reads each modified property as a field of its own, and Sentinel's table keeps them as an array. Even with the field fixed, this rule would alert on Bob's harmless calendar app along with Alice's grant. Before reading on, try to rewrite the selection so it matches the consent operation with mail or file scopes, and nothing else.

## How to fix it

> [!SUCCESS]- Show the answer
> The fixed rule keys on `OperationName`, which is a real column, and looks for risky scopes inside the modified property values. The path `TargetResources.modifiedProperties.newValue` crosses two arrays, which the in-browser evaluator follows by checking every element. Kusto cannot index into a dynamic array by path, so the page pipeline maps that path to the whole `TargetResources` column, and KQL's `contains` searches its text.

```sigma live focus="7-18"
title: User consented to an app with mail or file access
id: 5a9c3e71-2f4b-4d86-b1e0-7c3d9f2a6b18
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName: Consent to application
    Result: success
  selection_scope:
    TargetResources.modifiedProperties.newValue|contains:
      - 'Mail.Read'
      - 'Mail.Send'
      - 'MailboxSettings.ReadWrite'
      - 'Files.Read'
      - 'full_access_as_user'
      - 'EWS.AccessAsUser.All'
      - 'IMAP.AccessAsUser.All'
  condition: all of selection*
level: medium
```
```json events
[
  {"_expect": true, "_note": "Alice grants a phishing app mail and file access", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "alice@contoso.com", "ipAddress": "203.0.113.45"}}, "TargetResources": [{"displayName": "Document Viewer", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\"False\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\"[] => [[Scope: Mail.Read Files.ReadWrite.All offline_access User.Read]]\""}]}]},
  {"_expect": false, "_note": "Bob signs in to a calendar app that only reads his profile", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "bob@contoso.com", "ipAddress": "192.0.2.10"}}, "TargetResources": [{"displayName": "Contoso Calendar", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\"False\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\"[] => [[Scope: User.Read openid profile]]\""}]}]},
  {"_expect": false, "_note": "An administrator updates an app's reply URL", "OperationName": "Update application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Contoso Portal", "modifiedProperties": [{"displayName": "AppAddress", "newValue": "\"https://portal.contoso.com/signin\""}]}]},
  {"_expect": false, "_note": "Consent is blocked by the risky app policy", "OperationName": "Consent to application", "Result": "failure", "InitiatedBy": {"user": {"userPrincipalName": "dave@contoso.com", "ipAddress": "203.0.113.46"}}, "TargetResources": [{"displayName": "Document Viewer", "modifiedProperties": [{"displayName": "ConsentAction.Permissions", "newValue": "\"[] => [[Scope: Mail.Read offline_access]]\""}]}]}
]
```
```yaml pipeline target="kusto"
name: Entra ID audit logs in Sentinel
priority: 100
transformations:
  - id: auditlogs_flatten
    type: field_name_mapping
    mapping:
      TargetResources.modifiedProperties.newValue: TargetResources
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\n| where "
```

`Mail.Read` also matches `Mail.ReadWrite` and `Mail.ReadBasic`, and `Files.Read` matches every `Files.Read*` and `Files.ReadWrite*` scope, which is the intent. `EWS.AccessAsUser.All` and `IMAP.AccessAsUser.All` give the same mailbox access through older protocols. They belong in the list too. The Splunk and ES|QL tabs keep the dotted path, so map it in a pipeline for your own ingest: Splunk's JSON extraction names array members with `{}`, and Elastic's Azure integration stores the audit log under `azure.auditlogs.properties`. The blocked consent gets its own low-severity rule, SigmaHQ's [End User Consent Blocked](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_end_user_consent_blocked.yml), because it shows who received the phishing link.

## Approved apps

Identify approved apps in your filter file by `TargetResources.id`, the object ID of the app's service principal in your tenant. You'll find it in the consent event and under Enterprise applications.

If you allow user consent, an approved mail client or CRM plugin can request `Mail.Read` too. Anyone registering an app can copy its display name, which makes the name a poor way to recognise the approved app. Review the list of IDs every quarter.

```yaml [filters/approved-mail-apps.yml]
title: Contoso approved mail apps
logsource:
  product: azure
  service: auditlogs
filter:
  rules:
    - 5a9c3e71-2f4b-4d86-b1e0-7c3d9f2a6b18 # User consented to an app with mail or file access
  selection:
    TargetResources.id: '0b7c2f3e-5d41-4a8e-9c6b-2e1f0a9d8c47' # Contoso CRM for Outlook
  condition: not selection
```

## Severity and response

Treat a hit on an app you don't recognise as phishing that has already succeeded, even though the rule runs at medium. Remove the app's delegated permission grant, then revoke the user's sessions, because resetting the password alone can leave the refresh token working. The lasting fix is in the tenant, so set user consent to "verified publishers, low-impact permissions" and route other requests through the admin consent workflow. Admin consent then shows up as `Consent to application` with `ConsentContext.IsAdminConsent` set to true, and it deserves a high-severity rule of its own.

## Hunting tips

An app role granted through admin consent gets past the rule above. No user clicks Accept. In the Midnight Blizzard intrusion, Microsoft [reported](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) that the actor compromised a legacy test OAuth app with elevated access and used it to grant the Office 365 Exchange Online `full_access_as_app` role, which reads every mailbox. Alert on `Add app role assignment to service principal` naming `full_access_as_app`. SigmaHQ's [App Granted Privileged Delegated Or App Permissions](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_privileged_permissions.yml) matches that operation for any role. Review every app that holds it or `EWS.AccessAsUser.All`, as Microsoft's guidance advises.

If a first-party Microsoft app already has consent for the requested access, the sign-in won't produce a new `Consent to application` event. Push Security's ConsentFix research, as reported by NVISO and others, describes users signing in to the first-party Azure CLI app and pasting the `localhost` redirect URL, which carries the authorization code, into the attacker's page. Hunt in the Entra ID sign-in logs instead, for Azure CLI or Azure PowerShell sign-ins by users outside your engineering and admin groups. NVISO's test shows the attacker's half in `AADNonInteractiveUserSignInLogs`, with the same session ID as the victim's sign-in, so join the two tables on it and alert when the IP address differs.

## Testing the rule

Ask for mail access through Microsoft's own Graph PowerShell app, signed in as a test user who hasn't used it before.

```powershell
Connect-MgGraph -Scopes 'Mail.Read'
Disconnect-MgGraph
```

If the user can accept the prompt, look for the alert and then remove the test grant on the app's Permissions page under Enterprise applications. A user who sees "Need admin approval" couldn't make the grant. That's a useful result in production, although it leaves the rule for successful grants untested.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [App Granted Microsoft Permissions](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_permissions_msft.yml) | SigmaHQ/sigma | Delegated grants and app role assignments, the operation Midnight Blizzard used |
| [Delegated Permissions Granted For All Users](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_delegated_permissions_all_users.yml) | SigmaHQ/sigma | `Add delegated permission grant`, which an admin consent for the whole tenant writes |
| [Azure Illicit OAuth Consent Grant](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_illicit_consent_grant.yml) | dcrowder252/threat-hunting-detections | Every successful `Consent to application`, for review against your app inventory (experimental) |
| [Suspicious OAuth App File Download Activities](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/m365/threat_management/microsoft365_susp_oauth_app_file_download_activities.yml) | SigmaHQ/sigma | The Defender for Cloud Apps alert for an app pulling many SharePoint or OneDrive files after consent |

## References

- [SigmaHQ: End User Consent](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_end_user_consent.yml)
- [SigmaHQ: End User Consent Blocked](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_end_user_consent_blocked.yml)
- [SigmaHQ: App Granted Privileged Delegated Or App Permissions](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_privileged_permissions.yml)
- [Microsoft: Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants)
- [Microsoft: Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent)
- [Microsoft: Midnight Blizzard guidance for responders](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)
- [NVISO: Detecting ConsentFix OAuth2 authorization code phishing](https://blog.nviso.eu/2026/01/29/consentfix-a-k-a-authcodefix-detecting-oauth2-authorization-code-phishing/)
- [Push Security: ConsentFix debrief](https://pushsecurity.com/blog/consentfix-debrief)
- [ATT&CK T1528: Steal Application Access Token](https://attack.mitre.org/techniques/T1528/)
