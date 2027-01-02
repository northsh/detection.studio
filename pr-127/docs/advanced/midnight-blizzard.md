# Midnight Blizzard OAuth abuse

> Catch an actor that sprays a forgotten test tenant, grants a legacy OAuth app full_access_as_app and reads your executives' mail over EWS, using Entra ID audit and Exchange audit logs.

Source: https://detection.studio/docs/advanced/midnight-blizzard

> [!TIP] Page summary
> - Alert on `Add app role assignment to service principal` when the role is `full_access_as_app` or a Graph `Mail.*` role, and keep your backup and archiving apps in a [filter file](https://detection.studio/docs/filtering).
> - Alert on new secrets or certificates added to existing apps, as an actor who holds one can sign in as an app it didn't create.
> - Turn on `MailItemsAccessed` auditing and count distinct mailboxes per `ClientAppId` over EWS.
> - List every app that holds `full_access_as_app` or `EWS.AccessAsUser.All`, and remove the ones without an owner. Microsoft gives the same advice in its responder guidance.

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [Entra ID audit log](https://detection.studio/docs/sources/entra-id#audit-log-triggers) | A user, admin or app changes a directory object such as an account, role, app, policy or domain, or tries to | [A diagnostic setting](https://detection.studio/docs/sources/entra-id#collecting-the-entra-id-logs) with `AuditLogs` |
| [Exchange Online audit log](https://detection.studio/docs/sources/microsoft-365#exchange-mailbox-and-admin-events) | An owner, delegate or admin performs an audited mailbox action, or someone runs a cmdlet that changes Exchange Online | The Office 365 Management Activity API, or your SIEM's Microsoft 365 connector |

## The campaign

Midnight Blizzard (APT29, NOBELIUM) reached Microsoft's corporate email through a test tenant with no MFA and a legacy OAuth app. The app had elevated access to the corporate environment. The break-in dates from late 2023, and Microsoft reported it in January 2024. Your EDR (endpoint detection and response) agents see none of it, so this page works from Entra ID audit and Exchange audit logs.

> [!FIELD] Microsoft Threat Intelligence, 2024
> A password spray from residential proxies, with few attempts per account, succeeded against "a legacy, non-production test tenant account that did not have multifactor authentication (MFA) enabled". The actor compromised "a legacy test OAuth application that had elevated access to the Microsoft corporate environment", created more OAuth apps and "a new user account to grant consent", then used the test app to grant them "the Office 365 Exchange Online full_access_as_app role, which allows access to mailboxes". Microsoft says the proxy rotation "makes traditional indicators of compromise (IOC)-based detection infeasible".

Even if the password spray was too slow for your rules to catch, you can still follow the app's activity in your tenant. Look for the audit events that record consent, the role grant and subsequent mailbox reads.

CISA's Emergency Directive 24-02 followed in April 2024, after stolen mail turned out to hold credentials US agencies had shared with Microsoft.

| Stage | Log | Event or field |
| --- | --- | --- |
| Spray against test tenant | Entra ID sign-in logs | Failures with error 50126, then one success without MFA |
| New user to grant consent | Entra ID audit | `Add user`, then `Consent to application` |
| App role grant | Entra ID audit | `Add app role assignment to service principal`, `AppRole.Value` = `full_access_as_app` |
| New app credentials | Entra ID audit | `Add service principal credentials`, `Update application - Certificates and secrets management` |
| App signs in | Service principal sign-in logs | `AADServicePrincipalSignInLogs` in Sentinel |
| Mailbox reads | Exchange audit | `MailItemsAccessed` with an EWS `ClientInfoString` |

## Attack chain

<Flow title="Midnight Blizzard path to corporate mail" :steps="[
  { label: 'Password spray', kind: 'action', sub: 'residential proxies, few tries' },
  { label: 'Test tenant account', kind: 'account', sub: 'legacy, no MFA', group: 'Test tenant', icon: 'microsoft' },
  { label: 'Legacy OAuth app', kind: 'service', sub: 'elevated access to corporate', group: 'Test tenant', icon: 'microsoft' },
  { label: 'App permissions', kind: 'concept', via: 'grants in corporate tenant', branches: [
    { label: 'New OAuth apps', kind: 'service', sub: 'consented by new user', icon: 'microsoft' },
    { label: 'full_access_as_app', kind: 'concept', sub: 'Exchange Online app role', icon: 'microsoft' },
  ] },
  { label: 'Mailbox reads', kind: 'action', sub: 'EWS from many IPs', accent: true, icon: 'microsoft' },
]" />

The rules here cover the app role grant, the credentials and the mail reads. The spray itself is covered on [password spraying](https://detection.studio/docs/deeper/spraying), including the distributed case where every attempt comes from a new address. User consent phishing is on [illicit OAuth consent](https://detection.studio/docs/deeper/oauth-consent).

## Common rule failures

SigmaHQ's [App Granted Privileged Delegated Or App Permissions](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_privileged_permissions.yml) matches `properties.message`, a column Sentinel's `AuditLogs` table doesn't have. It is the public rule for the app role grant. The page pipeline adds the table name for the Kusto tab.

```sigma live exercise targets="kusto,splunk,esql" focus="6-7"
title: App granted privileged app permissions
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    properties.message: Add app role assignment to service principal
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "The legacy test app grants a new app full_access_as_app", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"app": {"displayName": "Legacy Test App", "servicePrincipalId": "4a1d7c2e-3b6f-4e90-8d15-2c7b9e0f6a31"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"full_access_as_app\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Mailbox Sync Utility\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"b3e8f1a6-7c24-4d59-9a0e-5f1c2d8b4e67\""}]}]},
  {"_expect": true, "_note": "A second app gets Graph Mail.ReadWrite as an app role", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"Mail.ReadWrite\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Calendar Helper\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"0f2a9c47-6e1b-4d83-b5a2-7c9e3f1d8b05\""}]}]},
  {"_expect": false, "_note": "The HR app gets User.Read.All for its directory sync", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"User.Read.All\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Contoso HR Sync\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"9d4c1b7e-2a58-4f36-8e0b-3c6f5a1d7e92\""}]}]}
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

Nothing matches, because the operation name is in `OperationName`. Rename the field and you get the opposite problem, as every app role grant fires at high, the HR sync included. Before reading on, try to match only grants of mailbox-wide roles, in Sentinel as well as Splunk.

## How to fix it

> [!SUCCESS]- Show the answer
> The fixed rule keys on `OperationName` and looks for the role inside `TargetResources.modifiedProperties`, where Entra ID writes `AppRole.Value`. `Mail.Read` also matches `Mail.ReadWrite` and `Mail.ReadBasic`, which is the intent. The Kusto pipeline maps the array path to the whole `TargetResources` column, the same trick as on [illicit OAuth consent](https://detection.studio/docs/deeper/oauth-consent#how-to-fix-it).

```sigma live focus="7-18"
title: App granted mailbox-wide app permission
id: 3f6b2d84-9c1e-4a7f-b5d2-8e0c4a1f7b93
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName: Add app role assignment to service principal
    Result: success
  selection_role:
    TargetResources.modifiedProperties.newValue|contains:
      - 'full_access_as_app'
      - 'Mail.Read'
      - 'Mail.Send'
      - 'MailboxSettings.ReadWrite'
      - 'Files.Read.All'
      - 'Sites.Read.All'
  condition: all of selection*
level: high
```
```json events
[
  {"_expect": true, "_note": "The legacy test app grants a new app full_access_as_app", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"app": {"displayName": "Legacy Test App", "servicePrincipalId": "4a1d7c2e-3b6f-4e90-8d15-2c7b9e0f6a31"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"full_access_as_app\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Mailbox Sync Utility\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"b3e8f1a6-7c24-4d59-9a0e-5f1c2d8b4e67\""}]}]},
  {"_expect": true, "_note": "A second app gets Graph Mail.ReadWrite as an app role", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"Mail.ReadWrite\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Calendar Helper\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"0f2a9c47-6e1b-4d83-b5a2-7c9e3f1d8b05\""}]}]},
  {"_expect": false, "_note": "The HR app gets User.Read.All for its directory sync", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"User.Read.All\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Contoso HR Sync\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"9d4c1b7e-2a58-4f36-8e0b-3c6f5a1d7e92\""}]}]},
  {"_expect": false, "_note": "The approved backup service is granted full_access_as_app again", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"full_access_as_app\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\"Contoso Mail Backup\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\"6e0b3d9a-1f47-4c82-a5e3-8b2d7f4c1a96\""}]}]},
  {"_expect": false, "_note": "A grant that failed", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "failure", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\"full_access_as_app\""}]}]}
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
```yaml filter focus="8-9"
title: Contoso approved mailbox apps
logsource:
  product: azure
  service: auditlogs
filter:
  rules:
    - 3f6b2d84-9c1e-4a7f-b5d2-8e0c4a1f7b93 # App granted mailbox-wide app permission
  selection:
    TargetResources.modifiedProperties.newValue|contains: '6e0b3d9a-1f47-4c82-a5e3-8b2d7f4c1a96' # Contoso Mail Backup
  condition: not selection
```

Exclude by the service principal's object ID, as the app's owner picks its display name and an attacker can copy "Contoso Mail Backup". Review the filter file each quarter, with the app inventory from the page summary.

### New credentials on an existing app

Adding a secret or certificate to an app is a common way to sign in as one you didn't build. Microsoft doesn't say how the actor signed in as the legacy app, but it's the same move as [cloud IAM persistence](https://detection.studio/docs/deeper/iam-persistence) in AWS. Match the operation names with `contains`, as Microsoft's docs, SigmaHQ and Sentinel spell the "Certificates and secrets management" one with different dashes and spacing.

```sigma live focus="7-11"
title: Credential added to an existing app
id: 8d2a7e15-4b9c-4f06-a3e1-6c5b0d9f2a74
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName|contains:
      - 'Add service principal credentials'
      - 'Certificates and secrets management'
    Result: success
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "A new client secret on the legacy test app", "OperationName": "Update application - Certificates and secrets management ", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "test-admin@contoso.com", "ipAddress": "198.51.100.23"}}, "TargetResources": [{"displayName": "Legacy Test App", "type": "Application"}]},
  {"_expect": true, "_note": "A certificate added to a service principal", "OperationName": "Add service principal credentials", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Mailbox Sync Utility", "type": "ServicePrincipal"}]},
  {"_expect": false, "_note": "An engineer updates an app's reply URL", "OperationName": "Update application", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Contoso Portal", "type": "Application"}]}
]
```

Expect noise from secret rotation pipelines. Put each pipeline's service principal in a filter file by `InitiatedBy.app.servicePrincipalId`, and keep human-added credentials in the alert.

### Mailbox reads over EWS

One app reading many mailboxes over EWS within minutes is the pattern to page on. Microsoft's guidance looks for apps that read mail "using sync operation or multiple email messages using bind operation". The base rule below picks out `MailItemsAccessed` from an app over EWS, and the correlation fires when one `ClientAppId` reads five or more mailboxes in ten minutes. It's the same shape as Splunk's "O365 Multiple Mailboxes Accessed via API" detection. Microsoft's [EWS deprecation notice](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-ews-exchange-online) says Exchange Online began turning EWS off in October 2026 and finishes in April 2027, so build the same count for apps that read mail through Graph.

```sigma live focus="6-10"
title: App reads mail over EWS
name: ews_app_mail_read
logsource:
  product: m365
  service: exchange
detection:
  selection:
    Operation: MailItemsAccessed
    ClientInfoString|startswith: 'Client=WebServices;ExchangeWebServices'
    ClientAppId|exists: true
  condition: selection
level: low
---
title: One app reads many mailboxes over EWS
correlation:
  type: value_count
  rules:
    - ews_app_mail_read
  group-by:
    - ClientAppId
  timespan: 10m
  condition:
    field: MailboxOwnerUPN
    gte: 5
level: high
```
```json events
[
  {"_expect": true, "_note": "Mailbox Sync Utility reads the CEO's mailbox over EWS", "Operation": "MailItemsAccessed", "Workload": "Exchange", "MailboxOwnerUPN": "ceo@contoso.com", "ClientAppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "AppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0", "ClientIPAddress": "203.0.113.140"},
  {"_expect": true, "_note": "The same app reads a security lead's mailbox from another address", "Operation": "MailItemsAccessed", "Workload": "Exchange", "MailboxOwnerUPN": "seclead@contoso.com", "ClientAppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "AppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0", "ClientIPAddress": "198.51.100.61"},
  {"_expect": false, "_note": "Alice reads her own mail in Outlook on the web", "Operation": "MailItemsAccessed", "Workload": "Exchange", "MailboxOwnerUPN": "alice@contoso.com", "ClientInfoString": "Client=OWA;Action=ViaProxy", "ClientIPAddress": "192.0.2.40"},
  {"_expect": false, "_note": "Alice sends a message", "Operation": "Send", "Workload": "Exchange", "MailboxOwnerUPN": "alice@contoso.com", "ClientInfoString": "Client=OWA;Action=ViaProxy", "ClientIPAddress": "192.0.2.40"}
]
```
```json replay
[
  {"note": "One app reads five mailboxes in four minutes", "alert": true, "every": "1m", "events": [
    {"_times": 5, "Operation": "MailItemsAccessed", "MailboxOwnerUPN": "user{n}@contoso.com", "ClientAppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0"}
  ]},
  {"note": "A room-booking app reads its own mailbox fifty times", "alert": false, "every": "10s", "events": [
    {"_times": 50, "Operation": "MailItemsAccessed", "MailboxOwnerUPN": "rooms@contoso.com", "ClientAppId": "2b6d0f8e-91c4-4a57-8e3d-6f5a4c3b2d10", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0"}
  ]}
]
```

Your mail backup and journaling apps can read five or more mailboxes on each run. To keep those jobs out of the correlation, put their `ClientAppId` values in a filter file on the base rule. Another app can share the same name, so use the IDs.

## Hunting tips

- Pull every service principal that holds `full_access_as_app`, `EWS.AccessAsUser.All` or a Graph `Mail.*` app role, with its owner and last sign-in. Anything without a living owner is the legacy test app in your tenant.
- Join `Add app role assignment to service principal` to `AADServicePrincipalSignInLogs` on the app, and look at the first sign-in after the grant. A first sign-in from a residential ISP address is the pattern Microsoft describes.
- Check test, dev and acquired tenants for accounts without MFA and for apps trusted by production.
- Hunt for `Add user` followed by `Consent to application` from the same new account within a day. Microsoft says the actor created a user only to grant consent.
- Audit who holds the `ApplicationImpersonation` role on Exchange Server. Microsoft's 2024 guidance names it, and Exchange Online [retired it](https://techcommunity.microsoft.com/blog/exchange/retirement-of-rbac-application-impersonation-in-exchange-online/4062671) in 2025.
- Use `MailItemsAccessed` to scope what was read once you have the app ID. Group by `MailboxOwnerUPN` and `ClientIPAddress`, as IOC lists of proxy addresses won't help here.

- [Entra ID hardening controls](https://detection.studio/docs/sources/entra-id#hardening-controls-and-their-events): Events that show MFA or Conditional Access being weakened.

## Lab plan

> [!NOTE] Labs
> Each step in the upcoming Labs runs should produce the telemetry listed, and the rule named should fire on it.

| Step | Command in lab tenant `lab.example.com` | Telemetry | Rule |
| --- | --- | --- | --- |
| 1 | `curl -d grant_type=password ... https://login.microsoftonline.com/<lab-tenant>/oauth2/v2.0/token`, one password for 20 users | Sign-in logs, error 50126, ROPC protocol | [Spraying](https://detection.studio/docs/deeper/spraying) correlation |
| 2 | `az ad user create --display-name svc-consent --user-principal-name svc-consent@lab.example.com` | Audit `Add user` | None, `Add user` then consent hunt |
| 3 | `az ad app credential reset --id <legacy-app-id> --append` | Audit `Update application - Certificates and secrets management` | Credential added to an existing app |
| 4 | `az ad app permission add --id <new-app-id> --api <EXO> --api-permissions <role>=Role`, then `az ad app permission admin-consent --id <new-app-id>` | Audit `Add app role assignment to service principal`, `Consent to application` | App granted mailbox-wide app permission |
| 5 | EWS `FindItem` with a client credentials token against six lab mailboxes | `AADServicePrincipalSignInLogs`, `MailItemsAccessed` with EWS `ClientInfoString` | One app reads many mailboxes over EWS |

In step 4, `<EXO>` is Exchange Online's app ID `00000002-0000-0ff1-ce00-000000000000` and `<role>` is the `full_access_as_app` role ID `dc890d15-9560-4a4c-9b7f-a736ec74ec40`, the same GUIDs Splunk's detection for this grant uses.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [App Granted Privileged Delegated Or App Permissions](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_privileged_permissions.yml) | SigmaHQ/sigma | Every `Add app role assignment to service principal`, through `properties.message` (test) |
| [App Granted Microsoft Permissions](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_permissions_msft.yml) | SigmaHQ/sigma | App role assignments and delegated grants (test) |
| [Added Credentials to Existing Application](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_credential_added.yml) | SigmaHQ/sigma | Certificates and secrets added to apps, through `properties.message` (test) |
| [Azure Service Principal or Application Credential Addition](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_service_principal_credential_addition.yml) | dcrowder252/threat-hunting-detections | Four credential operation names, as equality matches (experimental) |
| [Azure Service Principal Created](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_service_principal_created.yml) | SigmaHQ/sigma | `Add service principal`, the new apps step (test) |
| [Added Owner To Application](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_app_owner_added.yml) | SigmaHQ/sigma | New owners who can then add credentials (test) |
| [Azure Illicit OAuth Consent Grant](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_illicit_consent_grant.yml) | dcrowder252/threat-hunting-detections | Every successful `Consent to application` (experimental) |
| [Password Spray Activity](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_password_spray.yml) | SigmaHQ/sigma | Entra ID Protection's `passwordSpray` risk detection (test) |

## References

- [Microsoft: Midnight Blizzard, guidance for responders on nation-state attack](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)
- [Microsoft: Microsoft actions following attack by nation state actor Midnight Blizzard](https://msrc.microsoft.com/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard/)
- [CISA: ED 24-02, mitigating the significant risk from nation-state compromise of Microsoft corporate email system](https://cisa.gov/news-events/directives/ed-24-02-mitigating-significant-risk-nation-state-compromise-microsoft-corporate-email-system)
- [Microsoft: Microsoft Entra security operations guide for applications](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/architecture/security-operations-applications.md)
- [Microsoft: Entra audit log activity reference](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/monitoring-health/reference-audit-activities.md)
- [Microsoft Sentinel: High-privilege application role assigned to service principal](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/AuditLogs/ApplicationAppRoleAssignedHighPrivilege.yaml)
- [Splunk: O365 FullAccessAsApp Permission Assigned](https://github.com/splunk/security_content/blob/develop/detections/cloud/o365_fullaccessasapp_permission_assigned.yml)
- [Splunk: O365 Multiple Mailboxes Accessed via API](https://github.com/splunk/security_content/blob/develop/detections/cloud/o365_multiple_mailboxes_accessed_via_api.yml)
- [ATT&CK T1098.003: Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/)
- [Wiz: Midnight Blizzard breach, analysis and best practices](https://www.wiz.io/blog/midnight-blizzard-microsoft-breach-analysis-and-best-practices)
