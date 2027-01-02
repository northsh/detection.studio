var e=`---
icon: okta
title: Okta hardening
description: Turn on the Okta settings that limit a stolen admin session, and collect the events that show each one working or switched off.
badges: ["okta", "admin sessions", "API tokens", "hardening"]
---

> [!TIP] Page summary
> - Get the System Log out of Okta first, then set ThreatInsight to block and require phishing-resistant sign-in for admins.
> - Turn on protected actions, so a stolen admin session has to authenticate again before it changes a policy or an identity provider.
> - Tie each API token to a network zone.
> - Alert on changes to these settings, as an intruder with admin rights can undo them.

An Okta super admin can add an identity provider and sign in to your apps as another user, as [attackers did in 2023](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection/). The settings below help protect the account and limit what someone can do if they steal it. After you change a setting, look for the corresponding event in the [System Log](/docs/sources/okta).

> [!NOTE] Test in your own tenant
> The settings and events come from Okta's documentation for Identity Engine, read in December 2026. One read-only check in an Identity Engine test tenant added API values and event targets, so yours can differ. Several events on this page did not occur there. Trigger each event once before you rely on a rule that reads it.

## Order of work

| Step | Setting | Where in the Admin Console |
| --- | --- | --- |
| 1 | Send the System Log to your SIEM | Reports > Log Streaming, or [poll the API](/docs/sources/okta#collecting-the-system-log) |
| 2 | ThreatInsight on "Log and enforce security based on threat level" | Security > General |
| 3 | Phishing-resistant sign-in to the Admin Console, every time | Security > Authentication Policies > App sign-in |
| 4 | Protected actions, all of them | Applications > Okta Admin Console > Protected actions |
| 5 | Admin sessions of 12 hours, 15 minutes idle, bound to the IP address | The Admin Console app's Sign On tab, and Security > General |
| 6 | Super admin for the few people who need it | Security > Administrators |
| 7 | A network zone on each API token | Security > API > Tokens |

The order above is this handbook's recommendation. Okta's [HealthInsight list](https://help.okta.com/oie/en-us/content/topics/security/healthinsight/healthinsight-security-task-recomendations.htm) rates ThreatInsight and few super admins as critical.

| Setting to check | API call | Value |
| --- | --- | --- |
| Admin Console sign-in | \`GET /api/v1/policies/{policyId}/rules\` | \`phishingResistant\` is \`REQUIRED\`, and \`PT0S\` in \`reauthenticateIn\` means every time. The system catch-all rule stays below yours and allows two factors, so check that your rule covers every admin |
| Okta account management policy | \`GET /api/v1/policies?type=ACCESS_POLICY\` | Find it by its name |
| Email about protected actions | \`GET /api/v1/roles/SUPER_ADMIN/subscriptions\` | \`PROTECTED_ACTIONS_NOTIFICATION\` is in the list. Okta documents \`subscribed\` as the status of a mail that is on |
| Token network | \`GET /api/v1/api-tokens\` | \`network.connection\` isn't \`ANYWHERE\`. It can be missing, which this page reads as no limit |
| Support access | \`GET /api/v1/org/privacy/oktaSupport\` | \`DISABLED\`, or \`NOT_REQUESTED\` on a tenant that has yet to grant it |
| Identity Threat Protection | \`GET /api/v1/policies?type=\` with \`POST_AUTH_SESSION\`, \`ENTITY_RISK\` or \`SESSION_VIOLATION_DETECTION\` | Error 400 with \`E0000002\` means the tenant doesn't have the product |

## Admin sign-in

Okta counts passkeys, smart cards and FastPass over local loopback as [phishing-resistant](https://help.okta.com/oie/en-us/content/topics/identity-engine/authenticators/phishing-resistant-auth.htm). FastPass drops to a weaker method when the network blocks loopback, so require the phishing-resistant constraint in the policy as well as the authenticator. Remove SMS, email and voice from the admin policy.

For users who can't move to FastPass or FIDO2 yet, turn on number matching for Okta Verify push. In the password policy, lock an account after three failed sign-ins in 15 minutes, as the [STIG checks](https://cyber.trackr.live/stig/Okta_Identity_as_a_Service_%28IDaaS%29/1/1) ask. Each lock writes \`user.account.lock\`, a second signal for a password spray.

Enrolment needs the same strength. A rule in the [Okta account management policy](https://help.okta.com/oie/en-us/content/topics/identity-engine/policies/oamp-configure-enroll.htm) can ask for a phishing-resistant authenticator before a user adds or removes one, which stops a phished password and code from enrolling the attacker's phone. Users can lock themselves out this way, so agree on the [help desk process](/docs/deeper/mfa-fatigue) first.

| Event | What it tells you |
| --- | --- |
| \`user.authentication.auth_via_mfa\` with reason \`FastPass declined phishing attempt\` | FastPass [refused a fake site](https://sec.okta.com/articles/fastpassphishingdetection/), and other users probably got the same link |
| \`user.mfa.factor.activate\` | An authenticator was added. The targets are \`User\` and \`AuthenticatorEnrollment\` |
| \`user.mfa.factor.deactivate\` | An authenticator was removed. The only target seen was \`User\`, so look for the factor elsewhere in the event |
| \`user.mfa.factor.reset_all\` | All of a user's authenticators were removed |
| \`security.authenticator.lifecycle.deactivate\` | An authenticator was turned off for the whole org |

## Admin sessions

A session cookie taken after sign-in skips the policy above, so limit what it can do. [Protected actions](https://help.okta.com/oie/en-us/content/topics/security/admin-console-protected-actions.htm) ask for authentication again before an admin changes an identity provider, a sign-in policy or a super admin's authenticators, or creates an API token.

- Set the session to 12 hours and the idle time to 15 minutes, as [Okta recommends](https://help.okta.com/oie/en-us/content/topics/identity-engine/policies/modify-first-party-app-policies.htm). The setting covers the Admin Console and leaves out Workflows. [STIG finding V-273187](https://www.stigviewer.com/stigs/okta_identity_as_a_service_idaas/2025-11-19/finding/V-273187) asks for the same idle time.
- Turn on "IP binding for Admin Console". Okta then signs an admin out when the address changes. Binding to the network's AS number has been [on by default](https://sec.okta.com/articles/protectingadminsessions/) since October 2023.
- Keep \`DefaultExemptIpZone\` short, as addresses in it [bypass both bindings](https://help.okta.com/oie/en-us/content/topics/security/network/about-ip-exempt-zone.htm).
- Turn on the admin email for protected actions under Settings > Account, so a second admin hears about a new super admin.

| Event | What it tells you |
| --- | --- |
| \`security.session.detect_client_roaming\` | Either binding refused a session. An admin who switches on a VPN causes it too, so compare the second network with your own before you page someone |
| \`security.protected_action.attempt\` | An admin tried a protected action, named in words such as "Create API Token" in the \`displayName\` of the \`Protected Action\` target. The result is \`CHALLENGE\` or \`ALLOW\`, and normal admin work causes both |

The [sign-in locations page](/docs/sign-in-locations) compares networks for users outside the Admin Console.

## Admin roles, apps and API tokens

Rights spread through groups, apps and tokens as well as named admins. Review the four together.

| What to limit | Setting | Event to watch |
| --- | --- | --- |
| People | Custom admin roles for the help desk, out of reach of super admins | \`user.account.privilege.grant\`, \`group.privilege.grant\`, \`iam.resourceset.bindings.add\` |
| Service apps | The smallest role and scopes, with "Public client app admins" off | \`app.oauth2.client.privilege.grant\`, and \`app.oauth2.admin.consent.grant\` where \`actor.type\` isn't \`SystemPrincipal\`. Whether the API scopes tab writes the second is unconfirmed |
| API service integrations | Revoke the unused ones | \`integration.api_service.lifecycle.authorize\` |
| API tokens | "Token can be used from" a named zone | \`system.api_token.request_outside_allowed_range\`, and \`system.api_token.create\`, where only some events carry \`debugData.networkConnection\` |

An API token has the rights of the person who made it. It lasts 30 days and [renews with every use](https://help.okta.com/oie/en-us/content/topics/security/api.htm), so a token in regular use doesn't expire. A token set to "Any IP" has no range to be outside of, and you shouldn't expect the out-of-range event from it.

Keep one emergency super admin account and page on any use of it. Okta requires at least one super admin who has the role [assigned directly](https://help.okta.com/oie/en-us/content/topics/security/administrators-super-admin.htm), not through a group.

## Identity providers and Okta Support

For each [SAML identity provider](https://help.okta.com/oie/en-us/content/topics/security/idp-add-saml.htm) you keep, exclude admins from account linking and accept only the username pattern that partner uses. Then deny the Admin Console to anyone who came in through another provider. \`system.idp.lifecycle.create\` should match a change request, and so should \`system.idp.key.create\`, which adds a signing certificate.

Leave [support access](https://help.okta.com/oie/en-us/content/topics/settings/settings-support-access.htm) off between cases. Granting it gives Okta Support read-only admin access for 24 hours. Treat \`user.session.impersonation.initiate\` without an open support case as an incident.

## Blocked and allowed requests

ThreatInsight, network zones and IoC Protection refuse bad addresses before sign-in. \`DefaultEnhancedDynamicZone\` covers anonymising proxies and is [inactive until you turn it on](https://help.okta.com/oie/en-us/content/topics/security/network/about-enhanced-dynamic-zones.htm). IoC Protection is on by default for [Identity Engine orgs in commercial cells](https://help.okta.com/oie/en-us/content/topics/security/ioc-protection.htm).

A request that one of these flagged and still let through deserves an alert. The rule below looks for a successful result. Before reading on, try to make both allowed requests alert and both blocked ones stay quiet.

\`\`\`sigma live exercise focus="6-11"
title: Attacker address allowed by Okta
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - security.threat.detected
      - security.threat.ioc.detect
      - security.request.blocked
    outcome.result: SUCCESS
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A high-threat address gets through, as ThreatInsight only logs", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": true, "_note": "A known attacker address gets through, as IoC Protection is off", "eventType": "security.threat.ioc.detect", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": false, "_note": "A network zone blocks a proxy", "eventType": "security.request.blocked", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS", "reason": "NETWORK_ZONE_BLOCKLIST"}},
  {"_expect": false, "_note": "ThreatInsight refuses a request", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "DENY"}}
]
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
\`\`\`

> [!SUCCESS]- Show the answer
> Match \`ALLOW\`. For \`security.request.blocked\`, \`SUCCESS\` means [the block worked](https://help.okta.com/oie/en-us/content/topics/security/network/unblock-false-positives.htm), so the first rule alerts on the one request Okta stopped. ThreatInsight and IoC Protection write \`ALLOW\` when they let a request through.
>
> \`ALLOW\` also points at the setting to fix: ThreatInsight in its log mode, or IoC Protection switched off.

\`\`\`sigma live focus="7-11"
title: Attacker address allowed by Okta
id: 3f1b8c57-6e0d-4a92-b7c4-5d2a9e60f814
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - security.threat.detected
      - security.threat.ioc.detect
    outcome.result: ALLOW
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "A high-threat address gets through, as ThreatInsight only logs", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": true, "_note": "A known attacker address gets through, as IoC Protection is off", "eventType": "security.threat.ioc.detect", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": false, "_note": "A network zone blocks a proxy", "eventType": "security.request.blocked", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS", "reason": "NETWORK_ZONE_BLOCKLIST"}},
  {"_expect": false, "_note": "ThreatInsight refuses a request", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "DENY"}}
]
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
\`\`\`

ThreatInsight judges the request before sign-in, so its events can arrive [without a username](https://help.okta.com/oie/en-us/content/topics/security/threat-insight/configure-threatinsight-system-log.htm). Join them to sign-ins on \`client.ipAddress\`.

## Changes to the settings

An intruder with admin rights can switch these protections off one at a time. Each switch writes an event of its own, and in most tenants they are rare enough to alert on without a threshold.

\`\`\`sigma live focus="7-12"
title: Okta protection setting changed
id: 8a5e2d90-1c74-4b3f-9e06-b2f7d4c1a368
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - security.protected_action.settings.update
      - security.threat.configuration.update
      - security.ioc_protection.status.update
      - security.session_protection.status.update
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker turns off a protected action", "eventType": "security.protected_action.settings.update", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker changes the ThreatInsight configuration", "eventType": "security.threat.configuration.update", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin confirms a protected action", "eventType": "security.protected_action.attempt", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}}
]
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
\`\`\`

Policies, zones and the log stream have more event types. Password protection has one too, \`security.attack_protection.settings.update\`.

| Control | Event types that show it weakened |
| --- | --- |
| Sign-in and session policies | \`policy.lifecycle.update\`, \`.deactivate\`, \`.delete\`, and the same three for \`policy.rule\` |
| ThreatInsight | \`security.threat.configuration.update\`, seen without a target or change details. Read the setting after an alert |
| Network zones | \`zone.update\`, \`zone.deactivate\`, \`zone.delete\` |
| Identity providers | \`system.idp.lifecycle.update\`, \`system.idp.key.update\` |
| Log export | \`system.log_stream.lifecycle.deactivate\`, \`.delete\`, \`event_hook.deactivated\`, \`event_hook.deleted\` |

<Cards>
<Card href="/docs/sources/okta#how-to-fix-it" title="Policy and log stream rules">Rules for the first and last rows, with a filter for Terraform.</Card>
</Cards>

## User reports

Turn on the emails for a new sign-on, a changed password and a changed authenticator under Security > General, with the link to report suspicious activity. The new sign-on email is [off by default for new orgs](https://help.okta.com/oie/en-us/content/topics/security/security_general.htm). A user's report writes \`user.account.report_suspicious_activity_by_enduser\`, and its debug data holds the [transaction ID](https://help.okta.com/oie/en-us/content/topics/security/suspicious-activity-reporting.htm) of the event they objected to. Search for that ID first.

## Identity Threat Protection

With this licence, Okta judges a session after sign-in as well. Session protection has a Monitoring mode that [records violations without acting](https://help.okta.com/oie/en-us/content/topics/itp/configure-session-protection.htm), so read a few weeks of it before you switch to Enforced. The default entity risk rule [only logs](https://help.okta.com/oie/en-us/content/topics/itp/entity-risk-policy.htm). Add one that signs the user out when risk turns high.

Orgs with Adaptive MFA and no such licence get some of the events, including \`user.risk.detect\`. To see them in Okta, an admin needs the super admin role assigned [directly](https://help.okta.com/oie/en-us/content/topics/itp/system-log-events.htm).

## Hardening guides

Start from the Okta IDaaS STIG even if you don't work for the US government. Okta wrote it with DISA, and each check names the Admin Console setting it tests. Run HealthInsight next to see which of those your tenant fails today.

<Cards>
<Card title="DISA: Okta IDaaS STIG" icon="shield" href="https://www.stigviewer.com/stigs/okta_identity_as_a_service_idaas">The checklist Okta and DISA published in 2025. Read the high-severity findings first, then the session and lockout checks.</Card>
<Card title="Okta Security: STIG update for non-human identities" icon="shield" href="https://sec.okta.com/articles/2026/02/okta-STIG-hardening-nhi/">Okta's notes on the STIG revision. Read the API token and service app sections, as those are the credentials attackers reuse after a breach.</Card>
<Card title="Okta Help: HealthInsight tasks" icon="shield" href="https://help.okta.com/oie/en-us/Content/topics/security/healthinsight/healthinsight-security-task-recomendations.htm">The settings Okta audits under Security, HealthInsight, each rated for security and end-user impact. Start with the tasks that change sign-on policy.</Card>
<Card title="Okta Security: Protecting admin sessions" icon="shield" href="https://sec.okta.com/protectingadminsessions">Okta's own guide for admin accounts after the 2023 support breach. Read the admin session binding and protected actions sections.</Card>
<Card title="CISA: Phishing-resistant MFA" icon="shield" href="https://cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf">The 2022 fact sheet on FIDO and PKI authenticators. Read the section on which accounts to move first.</Card>
</Cards>

## References

- [Okta: Event types](https://developer.okta.com/docs/reference/api/event-types/)
- [Okta Help: Protected actions](https://help.okta.com/oie/en-us/content/topics/security/admin-console-protected-actions.htm)
- [Okta Help: API tokens](https://help.okta.com/oie/en-us/content/topics/security/api.htm)
- [Okta Help: IoC protection](https://help.okta.com/oie/en-us/content/topics/security/ioc-protection.htm)
- [Okta Help: ThreatInsight events](https://help.okta.com/oie/en-us/content/topics/security/threat-insight/configure-threatinsight-system-log.htm)
- [Okta Security: Cross-tenant impersonation](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection/)
- [Okta Security: Blocking anonymizers](https://sec.okta.com/articles/blockanonymizers/)
- [ASD Blueprint: Multi-factor authentication](https://blueprint.asd.gov.au/security-and-governance/essential-eight/multi-factor-authentication/)
`;export{e as default};
//# sourceMappingURL=okta-hardening-BqBY9lGj.js.map