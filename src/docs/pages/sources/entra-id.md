---
icon: microsoft
title: Microsoft Entra ID
description: Route every Entra ID sign-in and audit log to your SIEM, map the Sentinel and Elastic field names for Sigma, and alert when someone weakens Conditional Access, PIM or consent settings.
badges: ["azure / auditlogs", "azure / signinlogs", "hardening", "filters"]
---

> [!TIP] Page summary
> - Create a diagnostic setting that sends every sign-in category, `AuditLogs`, the risk logs and `MicrosoftGraphActivityLogs` to your SIEM. Entra keeps ordinary sign-in and audit logs for 30 days at most, so your SIEM holds the year you'll need.
> - Rewrite SigmaHQ's Conditional Access rules on `OperationName`. They match `properties.message`, a field none of the common collection paths carry.
> - Alert on every Conditional Access, PIM setting, cross-tenant access and authorisation policy change, and exclude your policy-as-code service principal with a filter file.
> - Alert on any sign-in by an emergency access account.

A change that exempts an account from MFA can be easy to miss in Entra's `AuditLogs`. It takes up a single row, as does adding a federated domain or granting a malicious app consent across the tenant.

Those changes can affect access to Microsoft 365, Azure and the apps you've federated to Entra ID. As you work back through the audit log to find out how someone gained that access, check which role gave them permission to make each change.

A Conditional Access Administrator can change access policies, but that role alone doesn't grant the wider powers of a Global Administrator. Granting tenant-wide consent requires separate permissions that depend on what the app requests. To investigate how someone got hold of a privileged account in the first place, look in the sign-in logs for signs of token theft or device code phishing.

<Cards>
<Card href="/docs/coverage/telemetry">Collection problems all SaaS sources share.</Card>
<Card href="/docs/sources/okta">The same page for the other big identity provider.</Card>
</Cards>

## Collecting the Entra ID logs

To send a log category to your SIEM, select it under Entra ID, Monitoring and health, Diagnostic settings. You'll need the Security Administrator role to create the setting. For sign-in logs, the tenant also needs Entra ID P1 or P2.

| Category | Sentinel table | Contains |
| --- | --- | --- |
| `SignInLogs` | `SigninLogs` | Interactive sign-ins, where a user typed a password or passed MFA |
| `NonInteractiveUserSignInLogs` | `AADNonInteractiveUserSignInLogs` | Token refreshes and sign-ins a client made for the user, where stolen tokens show up |
| `ServicePrincipalSignInLogs` | `AADServicePrincipalSignInLogs` | Apps signing in with a secret or certificate |
| `ManagedIdentitySignInLogs` | `AADManagedIdentitySignInLogs` | Azure managed identities |
| `AuditLogs` | `AuditLogs` | Every directory change: roles, policies, apps, users, domains |
| `ProvisioningLogs` | `AADProvisioningLogs` | Users created and updated by Workday, ServiceNow and other provisioning connectors |
| `RiskyUsers`, `UserRiskEvents`, `RiskyServicePrincipals`, `ServicePrincipalRiskEvents` | `AADRiskyUsers`, `AADUserRiskEvents` and others | ID Protection detections, which need P2 for full detail |
| `MicrosoftGraphActivityLogs` | `MicrosoftGraphActivityLogs` | Every Graph API request, which shows what a stolen token read |

If you're investigating the use of a stolen refresh token, the interactive sign-in may be only the beginning of the activity. Collect the non-interactive sign-ins and Graph activity as well. CISA's SCuBA baseline (MS.AAD.4.1v1) calls for the categories above, with managed identity and provisioning logs required when you use those features.

The destination you choose for a diagnostic setting depends on your SIEM, and one setting can send to several.

| Path | Use it for | Limits |
| --- | --- | --- |
| Log Analytics workspace | Sentinel, and the KQL queries on this page | Ingestion is billed per GB, and non-interactive and Graph activity logs dwarf the rest. [Decide which ones rules read](/docs/coverage/log-costs) before you send them |
| Event Hubs | Splunk's Microsoft Cloud Services add-on (`azure:monitor:aad`), Elastic's Azure integration and other SIEMs | You run and size the hub, and lost consumer checkpoints mean lost or repeated events |
| Storage account | Cheap long-term archive | Not searchable without another tool |
| Microsoft Graph API (`/auditLogs/signIns`, `/auditLogs/directoryAudits`) | Small tenants and ad hoc pulls | Microsoft documents HTTP 429 throttling that returns empty results, and tells you to stream to Log Analytics instead |
| Defender XDR advanced hunting | Joining sign-ins to endpoint data | Its own table and field names, covered on the [Sentinel](/docs/sentinel) page |

Think about what you'll have left if someone reports an incident on day 31. For audit logs and sign-ins, Entra keeps 7 days on the free tier and 30 days on P1 or P2. By then you'll be relying on the copy in your SIEM, even if you upgrade the tenant afterwards.

Risky sign-ins have a longer window of 90 days on P2. For Graph activity, Microsoft says you'll only have a history if you route the logs somewhere.

## Audit log triggers

| Property | Detail |
| --- | --- |
| Written when | A user, admin or app changes a directory object such as an account, role, app, policy or domain, or tries to |
| Not written when | An account reads the directory through Microsoft Graph, which goes to `MicrosoftGraphActivityLogs` |
| Setting | `AuditLogs` in the diagnostic setting. Custom security attribute changes have their own category, `CustomSecurityAttributeAuditLogs` |

Filter on `Result` before alerting on a consent or role grant. It is `success`, `failure` or `timeout`. `InitiatedBy` holds either a user or an app, and a rule that reads the user branch alone misses changes made by a service principal. The old and new values in `TargetResources` are present only where they apply. Exchange Online also writes back to the directory as "Microsoft Substrate Management", which Microsoft calls informational.

<RulesReading source="azure//auditlogs" />

## Sign-in log triggers

| Property | Detail |
| --- | --- |
| Written when | A user, service principal or managed identity requests a token from Entra ID, including failed and interrupted sign-ins |
| Not written when | A Microsoft first-party app gets an app-only token for an internal job |
| Setting | One diagnostic setting category per sign-in type. `SignInLogs` holds the interactive ones |

Before counting sign-in failures, decide which values of `ResultType` correspond to the outcome you're looking for. A value other than `0` can describe an ordinary interruption, such as the stay-signed-in prompt (50140) or insufficient session information for single sign-on (50058). An interrupted sign-in can also show Conditional Access as not applied.

The IP address on a non-interactive row can be old. For confidential clients, Entra ID shows the address that got the original token instead of the one redeeming it, so a replayed token can appear to come from the user's own network. In Log Analytics, `TimeGenerated` is the arrival time, and `CreatedDateTime` is when the sign-in happened.

<RulesReading source="azure//signinlogs" />

## Fields and the Sigma logsource

No pySigma backend maps Sigma's Entra services to field names for you, so the field names in a rule only match the SIEM they were written against. The rules use `product: azure` with `service: signinlogs`, `auditlogs`, `riskdetection` or `pim`. `activitylogs` is the Azure subscription activity log, a different source.

| Sentinel column | Elastic field | Use it for |
| --- | --- | --- |
| `OperationName` | `azure.auditlogs.operation_name` | The audit action, such as `Update conditional access policy` |
| `InitiatedBy.user.userPrincipalName`, `InitiatedBy.app.servicePrincipalId` | `azure.auditlogs.properties.initiated_by.user.userPrincipalName`, `...initiated_by.app.servicePrincipalId` | Who made the change, person or app |
| `TargetResources` | `azure.auditlogs.properties.target_resources` | An array of the objects changed, with `modifiedProperties` old and new values |
| `UserPrincipalName` | `azure.signinlogs.properties.user_principal_name` | Who signed in |
| `ResultType` | `azure.signinlogs.properties.status.error_code` | `0` is success, anything else is an error code |
| `AuthenticationProtocol`, `ClientAppUsed` | `azure.signinlogs.properties.authentication_protocol`, `...client_app_used` | Device code flow, ROPC and legacy protocols |
| `ConditionalAccessStatus` | `azure.signinlogs.properties.conditional_access_status` | `success`, `failure` or `notApplied` |
| `SessionId`, `UniqueTokenIdentifier` | `UniqueTokenIdentifier` only, as `azure.signinlogs.properties.unique_token_identifier` | Tying sign-ins and Graph requests to one session |

Use `SessionId` to relate interactive and non-interactive sign-ins in the same session. Two countries in one session can be a clue to token replay, but check which IP address each event represents before drawing a conclusion. A recorded address may refer to an earlier sign-in.

## Hardening controls and their events

Someone weakening an Entra control leaves an audit row with the `OperationName` beside it below. The controls come from CISA's SCuBA Entra ID baseline, ASD's Blueprint and Microsoft's own guidance.

| Control | `OperationName` that shows it weakened |
| --- | --- |
| Conditional Access blocking legacy auth (MS.AAD.1.1v1), device code flow (MS.AAD.3.9v1) and risky sign-ins (MS.AAD.2.x) | `Update conditional access policy`, `Delete conditional access policy` |
| Trusted and blocked named locations | `Update named location`, `Delete named location` |
| Security Defaults, for tenants without Conditional Access | `Update security defaults` |
| SMS, voice and email OTP methods turned off (MS.AAD.3.5v2) | `Authentication Methods Policy Update` |
| No permanent active assignments to privileged roles (MS.AAD.7.4v1), granted only through PIM (MS.AAD.7.5v1) | `Add member to role`, `Add eligible member to role` |
| Global Administrator activation needs approval (MS.AAD.7.6v1) | `Update role setting in PIM` |
| Users can't register apps or consent to them (MS.AAD.5.1v1, 5.2v1), and guests have restricted access and invite rights (MS.AAD.8.1v1, 8.2v1) | `Update authorization policy` |
| Guest invites limited to approved domains (MS.AAD.8.3v1) | `Invite external user` to a domain outside your allow list |
| Inbound and outbound B2B trust | `Update the company default cross-tenant access setting`, `Add a partner to cross-tenant access setting`, `Update a partner cross-tenant access setting` |
| No unexpected federated domains, the path to [Golden SAML](/docs/deeper/golden-saml) | `Set domain authentication`, `Set federation settings on domain` |
| Application credentials limited and short-lived (MS.AAD.5.5v1 to 5.7v1) | `Add service principal credentials`, `Update application - Certificates and secrets management` |

`Update authorization policy` covers several SCuBA controls at once. Read `TargetResources.modifiedProperties` to see which setting moved. A change to the property Graph calls `permissionGrantPolicyIdsAssignedToDefaultUserRole` can reopen user consent, the setting behind [illicit OAuth consent](/docs/deeper/oauth-consent).

Emergency access accounts need particular attention. If you've excluded them from the Conditional Access policies that would normally block a sign-in, you'll want to hear about any use of those accounts as soon as it happens. Microsoft recommends alerting on every sign-in and keeping at least two cloud-only accounts on `*.onmicrosoft.com`, each protected with a FIDO2 key.

## Hardening guides

Start from CISA's SCuBA baseline, where each control has an ID you can put in a rule's `references`. ScubaGear checks your tenant against it. Use ASD's Blueprint when you want the exact setting value for a policy SCuBA only names.

<Cards>
<Card title="CISA: SCuBA Entra ID baseline" icon="shield" href="https://github.com/cisagov/ScubaGear/blob/main/PowerShell/ScubaGear/baselines/aad.md">Numbered controls for Conditional Access, MFA, PIM, app consent and guests. Read sections 2, 3 and 7 first, as they cover risky sign-ins, MFA methods and privileged roles.</Card>
<Card title="ASD Blueprint: Entra ID configuration" icon="shield" href="https://blueprint.asd.gov.au/configuration/entra-id">ASD's as-built settings for an Entra ID tenant on Microsoft 365 E5. Read the protection pages for authentication methods, Identity Protection and Conditional Access.</Card>
<Card title="ASD Blueprint: Authentication hardening" icon="shield" href="https://blueprint.asd.gov.au/security-and-governance/system-security-plan/system-hardening-authentication/">The authentication controls mapped to the ISM, including legacy auth, phishing-resistant MFA and account lockout. Read the sign-in logging controls first.</Card>
<Card title="CIS: Microsoft 365 Foundations Benchmark" icon="shield" href="https://www.cisecurity.org/benchmark/microsoft_365">Level 1 and Level 2 recommendations for the whole Microsoft 365 tenant, free as a PDF for non-commercial use. Read the Entra admin center section first.</Card>
<Card title="Microsoft: Conditional Access templates" icon="shield" href="https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/conditional-access/concept-conditional-access-policy-common.md">Microsoft's ready-made policies, grouped by identity, device and emerging threat. Read the policy list first, then compare it with the policies in your tenant.</Card>
</Cards>

Settings the table above doesn't cover:

- Require the built-in Phishing-resistant MFA authentication strength in a Conditional Access policy scoped to your privileged roles (SCuBA MS.AAD.3.6v1). The [authentication strengths](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/authentication/concept-authentication-strengths.md) doc lists which methods each built-in strength allows.
- Turn on [token protection](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/conditional-access/concept-token-protection.md) in Conditional Access for Exchange Online, SharePoint Online and Teams. It binds sign-in tokens to the device, so a replayed token from another machine fails. Run it in report-only mode first.
- Scope a location-based [Conditional Access policy to workload identities](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/conditional-access/workload-identity.md), so single-tenant service principals can only sign in from your egress ranges. It needs Workload Identities Premium and doesn't cover managed identities or multitenant apps.
- Set **Assignment required?** to Yes on the Microsoft Graph Command Line Tools and Azure PowerShell enterprise apps, then assign only your admin group. The [restrict an app to a set of users](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity-platform/howto-restrict-your-app-to-a-set-of-users.md) doc shows the setting.
- Require managed devices for authentication and for MFA registration (SCuBA MS.AAD.3.7v1 and 3.8v1). An attacker holding a phished password then can't register their own authenticator from an unmanaged laptop.
- Lower the [smart lockout](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/authentication/howto-password-smart-lockout.md) threshold to match your password spray tolerance, and keep it below the AD DS lockout threshold if you sync passwords. Custom values need Entra ID P1.

## Common rule failures

SigmaHQ's three Conditional Access rules match `properties.message`. The rule below is the update rule as it ships, run against events shaped like Sentinel's `AuditLogs` table.

```sigma live exercise targets="kusto,splunk,esql" focus="6-7"
title: CA policy updated
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    properties.message: Update conditional access policy
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker excludes their account from the MFA policy", "OperationName": "Update conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker deletes the policy that blocks device code flow", "OperationName": "Delete conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker adds their VPN exit to a trusted named location", "OperationName": "Update named location", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": false, "_note": "A helpdesk agent resets a password", "OperationName": "Reset user password", "Category": "UserManagement", "InitiatedBy": {"user": {"userPrincipalName": "helpdesk1@contoso.com", "ipAddress": "198.51.100.10"}}, "Result": "success"}
]
```
```yaml pipeline target="kusto"
name: Entra ID tables in Sentinel
priority: 100
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\n| where "
    rule_conditions:
      - type: logsource
        service: auditlogs
  - id: signinlogs_table
    type: replace
    pattern: '^'
    replacement: "SigninLogs\n| where "
    rule_conditions:
      - type: logsource
        service: signinlogs
```
```yaml pipeline target="esql"
name: Entra ID in Elastic
priority: 100
transformations:
  - id: auditlogs_ecs
    type: field_name_mapping
    mapping:
      OperationName: azure.auditlogs.operation_name
      InitiatedBy.app.servicePrincipalId: azure.auditlogs.properties.initiated_by.app.servicePrincipalId
    rule_conditions:
      - type: logsource
        service: auditlogs
  - id: signinlogs_ecs
    type: field_name_mapping
    mapping:
      UserPrincipalName: azure.signinlogs.properties.user_principal_name
    rule_conditions:
      - type: logsource
        service: signinlogs
postprocessing:
  - id: auditlogs_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-azure.auditlogs-*'
    rule_conditions:
      - type: logsource
        service: auditlogs
  - id: signinlogs_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-azure.signinlogs-*'
    rule_conditions:
      - type: logsource
        service: signinlogs
```

Before reading on, try to make all three attacker events alert. Look at the Kusto output too, where the Kusto backend wraps the dotted field name in single quotes.

## How to fix it

> [!SUCCESS]- Show the answer
> Match on `OperationName`, and cover deletions, named locations and Security Defaults in one rule. In KQL, `'properties.message'` is a string literal, so the shipped rule compares two constant strings and matches nothing even in a workspace that had the field. Keep dotted field names out of rules you convert to Kusto, or check the output before you deploy.
>
> Your policy-as-code pipeline, such as Terraform or Microsoft365DSC running as a service principal, will make most of the changes. Exclude its `servicePrincipalId` in a [filter file](/docs/filtering), so a person who signs in with the same admin role still alerts.

```sigma live focus="7-16"
title: Conditional Access policy or security defaults changed
id: 3b0f6f2e-8f2c-4a51-9d0e-6c2a1e7d4b90
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName:
      - Add conditional access policy
      - Update conditional access policy
      - Delete conditional access policy
      - Add named location
      - Update named location
      - Delete named location
      - Update security defaults
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "An attacker excludes their account from the MFA policy", "OperationName": "Update conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker deletes the policy that blocks device code flow", "OperationName": "Delete conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker adds their VPN exit to a trusted named location", "OperationName": "Update named location", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": false, "_note": "Terraform applies a reviewed policy change", "OperationName": "Update conditional access policy", "Category": "Policy", "InitiatedBy": {"app": {"displayName": "ca-terraform", "servicePrincipalId": "6f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5"}}, "Result": "success"},
  {"_expect": false, "_note": "A helpdesk agent resets a password", "OperationName": "Reset user password", "Category": "UserManagement", "InitiatedBy": {"user": {"userPrincipalName": "helpdesk1@contoso.com", "ipAddress": "198.51.100.10"}}, "Result": "success"}
]
```
```yaml filter focus="8-9"
title: Conditional Access changes made by Terraform
logsource:
  product: azure
  service: auditlogs
filter:
  rules:
    - 3b0f6f2e-8f2c-4a51-9d0e-6c2a1e7d4b90 # Conditional Access policy or security defaults changed
  ca_terraform:
    InitiatedBy.app.servicePrincipalId: 6f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5
  condition: not ca_terraform
```

The emergency access rule needs no filter. Name the accounts so a prefix match finds them, and send the alert to a channel someone reads at 3am.

```sigma live focus="7-10"
title: Emergency access account sign-in
id: 7c2e1d4a-5b6f-4e3a-8d9c-0a1b2c3d4e5f
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    UserPrincipalName|startswith:
      - bg-admin1@
      - bg-admin2@
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "Someone signs in with the first break-glass account", "UserPrincipalName": "bg-admin1@contoso.onmicrosoft.com", "ResultType": "0", "IPAddress": "203.0.113.50", "AppDisplayName": "Azure Portal"},
  {"_expect": true, "_note": "A failed attempt on the second account still alerts", "UserPrincipalName": "bg-admin2@contoso.onmicrosoft.com", "ResultType": "50126", "IPAddress": "203.0.113.50", "AppDisplayName": "Azure Portal"},
  {"_expect": false, "_note": "A normal admin signs in", "UserPrincipalName": "jane.doe@contoso.com", "ResultType": "0", "IPAddress": "198.51.100.42", "AppDisplayName": "Azure Portal"}
]
```

## Hunting tips

| Hunt | Search |
| --- | --- |
| Policies switched to report-only | `Update conditional access policy` where the new `state` in `TargetResources.modifiedProperties` is `enabledForReportingButNotEnforced`. Report-only looks enabled in a quick review and blocks nothing |
| Role assignments outside PIM | `Add member to role` where `InitiatedBy` isn't the PIM service principal. SigmaHQ's admin role rule notes that PIM writes the same operation each time an eligible role is activated |
| Device code and ROPC sign-ins | `AuthenticationProtocol` of `deviceCode` or `ropc` in `SigninLogs`. [Device code phishing](/docs/deeper/device-code-phishing) has the rules |
| New app credentials | `Add service principal credentials` on an app that already holds Graph application permissions, the persistence step after [OAuth consent](/docs/deeper/oauth-consent) |
| One session, two countries | Group `AADNonInteractiveUserSignInLogs` by `SessionId` and count distinct `Location`. More than one points to a replayed refresh token |
| Password spraying | Many `ResultType` 50126 failures from one IP across many users. [Password spraying](/docs/deeper/spraying) covers the thresholds, and [MFA fatigue](/docs/deeper/mfa-fatigue) the push storms that follow |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [CA Policy Updated by Non Approved Actor](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_aad_secops_ca_policy_updatedby_bad_actor.yml) | SigmaHQ/sigma | Conditional Access updates, on `properties.message` |
| [CA Policy Removed by Non Approved Actor](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_aad_secops_ca_policy_removedby_bad_actor.yml) | SigmaHQ/sigma | Conditional Access deletions, on `properties.message` |
| [New CA Policy by Non-approved Actor](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_aad_secops_new_ca_policy_addedby_bad_actor.yml) | SigmaHQ/sigma | New Conditional Access policies |
| [User Added To Privilege Role](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_priviledged_role_assignment_add.yml) | SigmaHQ/sigma | Permanent and eligible PIM role assignments |
| [Changes To PIM Settings](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_pim_change_settings.yml) | SigmaHQ/sigma | Role settings such as approval and MFA on activation |
| [Azure Domain Federation Settings Modified](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/audit_logs/azure_federation_modified.yml) | SigmaHQ/sigma | `Set federation settings on domain`, without `Set domain authentication` |
| [Use of Legacy Authentication Protocols](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_legacy_authentication_protocols.yml) | SigmaHQ/sigma | Legacy client apps, with a placeholder `Username: 'UPN'` you'll need to remove |
| [Application Using Device Code Authentication Flow](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_app_device_code_authentication.yml) | SigmaHQ/sigma | Device code sign-ins, on `properties.message` |
| [Azure Privileged Role Assignment](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_privileged_role_assignment.yml) | dcrowder252/threat-hunting-detections | Role assignments on `operationName` |
| [Azure Service Principal or Application Credential Addition](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_service_principal_credential_addition.yml) | dcrowder252/threat-hunting-detections | New secrets and certificates on existing apps |
| [Azure Illicit OAuth Consent Grant](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_illicit_consent_grant.yml) | dcrowder252/threat-hunting-detections | `Consent to application` |

## References

- [Microsoft: Configure Entra diagnostic settings for activity logs](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/monitoring-health/howto-configure-diagnostic-settings.md)
- [Microsoft: Log options for streaming to endpoints](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/monitoring-health/concept-diagnostic-settings-logs-options.md)
- [Microsoft: Entra data retention](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/monitoring-health/reference-reports-data-retention.md)
- [Microsoft: How to access activity logs](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/monitoring-health/howto-access-activity-logs.md)
- [Microsoft: Audit log activities reference](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/monitoring-health/reference-audit-activities.md)
- [Microsoft: Manage emergency access accounts](https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/identity/role-based-access-control/security-emergency-access.md)
- [CISA: SCuBA Microsoft Entra ID baseline](https://github.com/cisagov/ScubaGear/blob/main/PowerShell/ScubaGear/baselines/aad.md)
- [ASD Blueprint: Conditional Access design](https://blueprint.asd.gov.au/design/platform/identity/conditional-access)
- [Elastic: Azure audit log fields](https://github.com/elastic/integrations/blob/main/packages/azure/data_stream/auditlogs/fields/fields.yml)
- [Splunk: Azure Active Directory Add member to role data source](https://github.com/splunk/security_content/blob/develop/data_sources/azure_active_directory_add_member_to_role.yml)
- [SigmaHQ: Azure rules](https://github.com/SigmaHQ/sigma/tree/master/rules/cloud/azure)
- [Microsoft: Interactive user sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-interactive-sign-ins)
- [Microsoft: Non-interactive user sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins)
- [Microsoft: Entra audit logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs)
