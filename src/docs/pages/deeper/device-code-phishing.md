---
icon: shield
title: Device code phishing
description: Catch Entra ID sign-ins that use the device code flow, the device registration that follows, and block the flow with Conditional Access.
badges: ["T1528", "azure / signinlogs", "Sentinel", "filters"]
attack: ["T1528", "T1098.005"]
---

> [!TIP] Page summary
> - Alert on every successful sign-in with `AuthenticationProtocol` set to `deviceCode`, and allow your meeting room accounts by name and office range in a [filter file](/docs/filtering).
> - Raise a high alert when a device code token reaches the Device Registration Service through the Microsoft Authentication Broker.
> - Turn on a Conditional Access policy that blocks the device code flow under Authentication flows. Run it in report-only mode for a week first.

A user who receives a suspicious meeting invitation may still have signed in on Microsoft's own page and completed MFA. With device code phishing, the question is which machine received the tokens after they signed in.

To investigate, you'll need to recognise a device code sign-in in your logs and distinguish it from legitimate uses such as a shared display in a meeting room. If you suspect a session was stolen, look for a device registration afterwards as well.

The attacker starts the OAuth device code flow from their own machine, gets a short user code, and sends it to the target as a "meeting code" for a Teams call. The user opens `microsoft.com/devicelogin`, types the code, and signs in with their own MFA. The attacker's machine has been polling the token endpoint the whole time. It now holds an access token and a refresh token for that user. ATT&CK files it under [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/).

<Screenshot src="/images/docs/device-code-phishing/lure-message.png" alt="A chat from an external sender inviting Amira to a panel, telling her to open microsoft.com/devicelogin and enter the meeting code KQ7R4XW2N within 15 minutes" caption="The code at pin 1 came from Microsoft's own device code endpoint, so nothing in it looks forged. The external-sender banner and the 15-minute deadline at pin 2 are the parts your users can learn to spot." />


> [!FIELD] Microsoft Threat Intelligence, 2025
> Storm-2372 turned phished device codes into a Primary Refresh Token (PRT) by registering a device it controlled in Entra ID. It had targeted government, defence, telecoms and energy since August 2024, after first making contact over WhatsApp, Signal or Teams. From February 2025 it requested tokens for the Microsoft Authentication Broker client and used the refresh token to register the device. It then searched mailboxes through Microsoft Graph for words such as "password" and "admin". Microsoft later assessed Storm-2372 as part of Midnight Blizzard.

The timing of the invitation is a clue. The code expires after 15 minutes, which explains why these lures arrive shortly before the "meeting". Volexity reported the same flow from other Russian clusters in 2025. Proofpoint reports that financially motivated actors and phishing kits had picked it up by late 2025.

<Screenshot src="/images/docs/device-code-phishing/enter-code.png" alt="Two sign-in cards on login.microsoftonline.com, the first asking for the code KQ7R4XW2N, the second asking amira.haddad@contoso.com whether she is trying to sign in to Microsoft Authentication Broker" caption="Your user sees the real sign-in pages and completes their own MFA. The app named at pin 2 is the client the attacker asked for, and it's the AppDisplayName you'll find on the device code sign-in in SigninLogs." />


## Logs to collect

<LogsToCollect />

## Common rule failures

SigmaHQ's [Application Using Device Code Authentication Flow](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_app_device_code_authentication.yml) finds nothing in [Sentinel's](/docs/sentinel) `SigninLogs` table, which has no `properties.message` column. The table stores the flow in `AuthenticationProtocol`, with values from the Graph `protocolType` enum such as `oAuth2`, `ropc` and `deviceCode`.

```sigma live exercise focus="6-7"
title: Device code sign-in
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    properties.message: Device Code
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "The target types the attacker's code at microsoft.com/devicelogin and completes MFA", "UserPrincipalName": "amira.haddad@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "AppDisplayName": "Microsoft Authentication Broker", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "203.0.113.44", "IsInteractive": true},
  {"_expect": true, "_note": "A Teams Rooms device in the Sydney office signs in with a device code", "UserPrincipalName": "mtr-syd-level3@contoso.com", "AppDisplayName": "Microsoft Teams", "ResourceDisplayName": "Microsoft Teams Services", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "198.51.100.20", "IsInteractive": true},
  {"_expect": false, "_note": "A user signs in to Outlook on the web with the authorization code flow", "UserPrincipalName": "amira.haddad@contoso.com", "AppDisplayName": "Office 365 Exchange Online", "ResourceDisplayName": "Office 365 Exchange Online", "AuthenticationProtocol": "oAuth2", "ResultType": "0", "IPAddress": "198.51.100.31", "IsInteractive": true},
  {"_expect": false, "_note": "The target enters an expired code and the sign-in fails", "UserPrincipalName": "liam.oconnor@contoso.com", "AppDisplayName": "Microsoft Office", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "70019", "IPAddress": "203.0.113.44", "IsInteractive": true}
]
```

Check the results first. If you only looked at the failed sign-in, you might be pleased that the rule stayed quiet, but it missed the phishing sign-in as well as the other three events. Before reading on, try rewriting the selection so it picks up the phishing sign-in and ignores the failed attempt. Then decide how you'd handle the meeting room device.

## How to fix it

> [!SUCCESS]- Show the answer
> Match `AuthenticationProtocol: deviceCode` and keep only successful sign-ins, where `ResultType` is the string `0`. The meeting room device is a known, legitimate user of the flow, so it goes in a filter file with its account prefix and office range together. A phished user signing in from the office still alerts, and a stolen meeting room account used from a VPS still alerts.

```sigma live focus="7-10"
title: Device code sign-in to Entra ID
id: 0d7c4e1a-6b52-4f3e-9a8d-2c51e7f0b934
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    AuthenticationProtocol: deviceCode
    ResultType: '0'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "The target types the attacker's code at microsoft.com/devicelogin and completes MFA", "UserPrincipalName": "amira.haddad@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "AppDisplayName": "Microsoft Authentication Broker", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "203.0.113.44", "IsInteractive": true},
  {"_expect": false, "_note": "A Teams Rooms device in the Sydney office signs in with a device code", "UserPrincipalName": "mtr-syd-level3@contoso.com", "AppDisplayName": "Microsoft Teams", "ResourceDisplayName": "Microsoft Teams Services", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "198.51.100.20", "IsInteractive": true},
  {"_expect": true, "_note": "An attacker signs in with a phished meeting room account from a hosting provider", "UserPrincipalName": "mtr-syd-level3@contoso.com", "AppDisplayName": "Microsoft Office", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "192.0.2.77", "IsInteractive": true},
  {"_expect": false, "_note": "A user signs in to Outlook on the web with the authorization code flow", "UserPrincipalName": "amira.haddad@contoso.com", "AppDisplayName": "Office 365 Exchange Online", "ResourceDisplayName": "Office 365 Exchange Online", "AuthenticationProtocol": "oAuth2", "ResultType": "0", "IPAddress": "198.51.100.31", "IsInteractive": true},
  {"_expect": false, "_note": "The target enters an expired code and the sign-in fails", "UserPrincipalName": "liam.oconnor@contoso.com", "AppDisplayName": "Microsoft Office", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "70019", "IPAddress": "203.0.113.44", "IsInteractive": true}
]
```
```yaml filter focus="8-11"
title: Meeting room devices allowed to use device code
logsource:
  product: azure
  service: signinlogs
filter:
  rules:
    - 0d7c4e1a-6b52-4f3e-9a8d-2c51e7f0b934 # Device code sign-in to Entra ID
  meeting_rooms:
    UserPrincipalName|startswith: 'mtr-'
    IPAddress|cidr: 198.51.100.0/24
  condition: not meeting_rooms
```

Device code sign-ins are rare in a tenant that doesn't run Azure CLI logins or shared displays. There you can page on this rule. If your developers use `az login --use-device-code`, add their accounts and office range to the filter, and export the account list from their Entra ID group, as `SigninLogs` holds no group membership.

### Device registration through the broker

Storm-2372 turned a phished session into lasting access by registering its own device in Entra ID. A refresh token issued to the Microsoft Authentication Broker (`29d9ed98-a469-4536-ade2-f981bc1d605e`) can request a token for the Device Registration Service. The device it registers gets a PRT. Entra ID keeps marking a session that started with a device code. The Graph schema exposes that mark as `originalTransferMethod` with the value `deviceCodeFlow`. The rule below matches the broker reaching device registration on either field. It also catches the refresh made after the first sign-in.

```sigma live focus="6-12"
title: Device code token used to register a device
logsource:
  product: azure
  service: signinlogs
detection:
  selection_flow:
    - AuthenticationProtocol: deviceCode
    - OriginalTransferMethod: deviceCodeFlow
  selection_broker:
    AppId: 29d9ed98-a469-4536-ade2-f981bc1d605e
    ResourceDisplayName: Device Registration Service
  condition: all of selection_*
level: high
```
```json events
[
  {"_expect": true, "_note": "The attacker swaps the broker refresh token for a device registration token", "UserPrincipalName": "amira.haddad@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "ResourceDisplayName": "Device Registration Service", "AuthenticationProtocol": "none", "OriginalTransferMethod": "deviceCodeFlow", "ResultType": "0", "IPAddress": "203.0.113.44", "IsInteractive": false},
  {"_expect": false, "_note": "A new laptop joins Entra ID during Autopilot setup", "UserPrincipalName": "liam.oconnor@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "ResourceDisplayName": "Device Registration Service", "AuthenticationProtocol": "oAuth2", "OriginalTransferMethod": "none", "ResultType": "0", "IPAddress": "198.51.100.31", "IsInteractive": true}
]
```

If you can't find the refresh in the usual sign-in table, check which tables the converted query searches. The pipeline needs to map `signinlogs` to include `AADNonInteractiveUserSignInLogs` as well, because Sentinel records refresh-token redemptions as non-interactive sign-ins. Without that table, the rule misses the event above.

## Hunting tips

- During the policy's report-only week, read the "Report-only: Failure" results in the sign-in logs. The accounts you can explain go into the filter file.
- Microsoft's [authentication flows guide](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows) says a policy on all resources also blocks device registration by device code. Exclude the Device Registration Service (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`) only if you register kiosks that way.
- Blocked refreshes from a protocol-tracked session fail with `AADSTS530036`. Read each one after you enable the policy, as some may come from tokens an attacker already holds.
- Microsoft's Storm-2372 hunting query looks for an error code of 50199 followed by 0 for the same user in a short window, joined to a risky sign-in. Copy that pattern into your own SIEM before you trust a single success event.
- Look for clicks on `microsoft.com/devicelogin` or `login.microsoftonline.com/common/oauth2/deviceauth` in your email and Teams URL logs, and join the user to the next device code sign-in.
- Compare the IP and autonomous system of the first device code sign-in with the later non-interactive sign-ins. Storm-2372 used proxies near the target, so compare autonomous systems per user, as the country often matches.
- Check the Entra audit log for `Register device` with a default `DESKTOP-` name right after a broker sign-in. [Elastic's chain rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/persistence_entra_id_device_registration_to_prt_chain.toml) correlates the three steps.
- When you respond, delete the rogue device before you call `revokeSignInSessions`, as a device-bound PRT survives the revocation. Remove any [illicit OAuth consent](/docs/deeper/oauth-consent) grants as well, as they outlive a password reset too.

## Testing the rule

Sign in to the Azure CLI with a test account and type the code into the page it prints.

```bash
az login --use-device-code
az logout
```

Run the test before you turn on the blocking policy. The sign-in fails afterwards. `ResultType` then holds an error code instead of 0 and the rule stays quiet, so the same command tests the policy. The device registration rule needs a tool such as ROADtools and a tenant you can throw away.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Device Registration or Join Without MFA](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_ad_device_registration_or_join_without_mfa.yml) | SigmaHQ/sigma | Sign-ins to the Device Registration Service that passed Conditional Access without MFA |
| [Azure AD Threat Intelligence](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_threat_intel.yml) | SigmaHQ/sigma | The `investigationsThreatIntelligence` risk detection Microsoft listed for Storm-2372 |
| [Primary Refresh Token Access Attempt](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_prt_access.yml) | SigmaHQ/sigma | Identity Protection's `attemptedPrtAccess` risk detection |
| [Anomalous Token](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/identity_protection/azure_identity_protection_anomalous_token.yml) | SigmaHQ/sigma | Identity Protection's `anomalousToken` detection for replayed or odd tokens |
| [Azure Suspicious Device Registration](https://github.com/dcrowder252/threat-hunting-detections/blob/main/cloud/azure-entra-identity/azure_device_registration.yml) | dcrowder252/threat-hunting-detections | Every `Add device` or `Register device` audit event, experimental and wide, so baseline it first |
| [Application Using Device Code Authentication Flow](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/azure/signin_logs/azure_app_device_code_authentication.yml) | SigmaHQ/sigma | The device code flow itself, after you rename `properties.message` to `AuthenticationProtocol` |

## References

- [Microsoft Threat Intelligence: Storm-2372 conducts device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
- [Volexity: Multiple Russian threat actors targeting Microsoft device code authentication](https://www.volexity.com/blog/2025/02/13/multiple-russian-threat-actors-targeting-microsoft-device-code-authentication/)
- [Proofpoint: Access granted, phishing with device code authorization for account takeover](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)
- [Microsoft: Block authentication flows with Conditional Access policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)
- [Microsoft: OAuth 2.0 device authorization grant](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)
- [Elastic: Entra ID OAuth Device Code Grant by Microsoft Authentication Broker](https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/initial_access_entra_id_device_code_auth_with_broker_client.toml)
- [Microsoft Sentinel: Device code authentication from unseen autonomous system](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/MultipleDataSources/DeviceCodeSignInFromUnseenASN.yaml)
- [ATT&CK T1528: Steal Application Access Token](https://attack.mitre.org/techniques/T1528/)
