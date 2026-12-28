var e=`---
icon: okta
title: Okta
description: Collect the Okta System Log without gaps, map its fields for Sigma, and alert when someone weakens the controls that protect your tenant.
badges: ["okta", "System Log", "hardening", "filters"]
---

> [!TIP] Page summary
> - Poll the System Log API with your SIEM's Okta integration, and add Log Streaming only if you need alerts within seconds. Okta returns 90 days of history, so ship it to your SIEM and keep it there.
> - Alert on every policy, policy rule, network zone, identity provider and admin role change. SigmaHQ's policy rules miss \`deactivate\`, so use the fixed rule below.
> - Alert when your log stream or event hook stops. It's the first control an attacker with admin rights will switch off.
> - Require phishing-resistant authenticators for every admin, and keep admin session binding and protected actions turned on.

Okta is the front door to most of your SaaS apps, so an attacker who becomes an Okta admin owns all of them. In August 2023 Okta warned that attackers had talked help desks into resetting the MFA of super administrators, then added a second identity provider and used it to sign in as any user they liked. Two months later, an attacker took HAR files from Okta's own support system and replayed the session tokens inside them against customer tenants. In both cases, the attacker's work shows up in the System Log as admin activity.

> [!FIELD] Okta Security, 2023
> Okta's root cause analysis says the attacker reached files linked to 134 customers between 28 September and 17 October 2023, and used session tokens from those files to hijack the sessions of 5 customers.

## Collecting the System Log

You've got three ways to get events out of Okta, and they fail in different ways.

| Path | Delay | Failure mode |
| --- | --- | --- |
| System Log API polling (\`/api/v1/logs\`) | One polling interval | Falls behind under rate limits, then catches up from its cursor |
| Log Streaming to Amazon EventBridge or Splunk Cloud | Seconds | Okta makes [two delivery attempts](https://help.okta.com/en-us/content/topics/reports/log-streaming/about-log-streams.htm), then deactivates the stream until an admin turns it back on. It can't replay the gap, so alert on \`system.log_stream.lifecycle.deactivate\` from a second source |
| Event hooks | Seconds | One retry after a 3-second timeout, and only a subset of event types |

Polling is the copy you should trust. Okta's docs define a polling request as one with no \`until\` and \`sortOrder=ASCENDING\`, which returns every event in the order Okta committed it, and they tell you to follow the \`next\` link instead of paging with \`since\` and \`until\`, as that skips or repeats events.

<Cards>
<Card href="/docs/coverage/telemetry#api-and-webhook-sources" title="API and webhook sources">Cursors, checkpoints and 429s when you poll an API.</Card>
<Card href="/docs/time#late-events" title="Late events">Set the rule's look-back past the delay.</Card>
</Cards>

Integrations for each SIEM poll for you. Splunk's add-on writes the sourcetype \`OktaIM2:log\`, Elastic's integration writes \`logs-okta.system-*\`, and Microsoft Sentinel's content hub has an Okta Single Sign-On solution. Give the collector its own API token. Okta's rate limit buckets are shared by every client in the org that calls the same endpoint, so a separate token at least tells you, through \`transaction.detail.requestApiTokenId\`, which integration used up the quota. Okta writes \`system.org.rate_limit.warning\` and \`system.org.rate_limit.violation\` to the System Log when that happens, so alert on those too.

Okta keeps 90 days. A query that reaches further back succeeds, but only returns the events inside the window, and a \`since\` more than 180 days old fails. An incident you find on day 91 is gone from Okta, so your SIEM's retention for this source should be a year or more.

## System Log event triggers

| Property | Detail |
| --- | --- |
| Written when | A user signs in or verifies a factor, Okta evaluates a sign-on policy, or an admin or API token changes the org |
| Not written when | A user reuses an active Identity Engine session without another factor check, for \`user.authentication.verify\` |
| Setting | \`security.threat.detected\` depends on ThreatInsight, in its log mode or its log and enforce mode |

\`user.session.start\` records an attempt. \`FAILURE\` includes requests a policy blocked before Okta checked any credentials, and \`SUCCESS\` can come before another factor prompt or a later denial. Confirm access with \`policy.evaluate_sign_on\`.

The values of \`outcome.result\` depend on the event. \`policy.evaluate_sign_on\` uses \`ALLOW\`, \`CHALLENGE\` and \`DENY\`, so a rule on \`FAILURE\` misses a policy denial. \`user.authentication.sso\` is \`SUCCESS\` every time, even if the app then rejects the user. A denied push is \`user.mfa.okta_verify.deny_push\` in Classic Engine, and \`user.authentication.auth_via_mfa\` with reason \`INVALID_CREDENTIALS\` in Identity Engine.

<RulesReading source="okta//okta" />

## Fields and the Sigma logsource

Sigma's Okta rules use \`product: okta\` and \`service: okta\`, with field names written as dotted paths into Okta's JSON. Splunk keeps those names, and Elastic renames them, so you'll need a [pipeline](/docs/data-quality/field-mapping) for Elastic.

| Okta field | Elastic field | Use it for |
| --- | --- | --- |
| \`eventType\` | \`event.action\` | The action, such as \`policy.rule.deactivate\` |
| \`actor.alternateId\` | \`okta.actor.alternate_id\` | The user or app that did it |
| \`outcome.result\` | \`okta.outcome.result\` | \`SUCCESS\`, \`FAILURE\`, \`DENY\` and others |
| \`client.ipAddress\`, \`client.userAgent.rawUserAgent\` | \`okta.client.ip\` (copied to \`source.ip\`), \`okta.client.user_agent.raw_user_agent\` | Where it came from |
| \`securityContext.asNumber\`, \`securityContext.isProxy\` | \`okta.security_context.as.number\`, \`okta.security_context.is_proxy\` | The network's AS number, and whether it was an anonymising proxy |
| \`authenticationContext.externalSessionId\` | \`okta.authentication_context.external_session_id\` | Tying every action to one session |
| \`debugContext.debugData\` | \`okta.debug_context.debug_data\` | Request URI, risk and behaviour scores |
| \`target\` | \`okta.target\` | An array of the objects changed, so filter on it with care |
| \`transaction.detail.requestApiTokenId\` | \`okta.transaction.detail.request_api_token_id\` | The API token behind an automated change |

<Cards>
<Card href="/docs/deeper/saas-hunting">A pipeline for each SIEM.</Card>
</Cards>

\`authenticationContext.externalSessionId\` is the field you'll want first in an incident. Every action in one admin session carries the same value, so one search returns each action a hijacked session took.

## Hardening controls and their events

Each control below comes from Okta's own guidance or ASD's Blueprint. The event type is how you'll see someone turn it off.

| Control | Event types that show it weakened |
| --- | --- |
| Phishing-resistant authenticators (FastPass, FIDO2) for admins, as ASD's Blueprint requires for privileged users | \`security.authenticator.lifecycle.deactivate\`, \`system.mfa.factor.deactivate\`, \`user.mfa.factor.deactivate\` |
| Authentication and session policies | \`policy.lifecycle.update\`, \`.deactivate\`, \`.delete\`, and the same three for \`policy.rule\` |
| Network zones that block anonymisers | \`zone.update\`, \`zone.deactivate\`, \`zone.delete\` |
| Few super admins, custom roles for the rest | \`user.account.privilege.grant\`, \`group.privilege.grant\`, \`iam.resourceset.bindings.add\` |
| No inbound federation you didn't set up | \`system.idp.lifecycle.create\`, \`system.idp.lifecycle.update\` |
| No unscoped API tokens | \`system.api_token.create\` |
| ThreatInsight and password attack protection | \`security.attack_protection.settings.update\` |
| Logs leaving the tenant | \`system.log_stream.lifecycle.deactivate\`, \`.delete\`, \`event_hook.deactivated\`, \`event_hook.deleted\` |

Admin session binding ends an admin console session when requests arrive from a different AS number, which stops a replayed HAR file token. Okta's support guidance suggests watching \`user.session.access_admin_app\` for admin console sign-ins from unexpected places.

## Hardening guides

Start from the Okta IDaaS STIG even if you don't work for the US government. Okta wrote it with DISA, each check names the Admin Console setting it tests, and version 1.1 added network and non-human identity checks. Run HealthInsight next to see which of those your tenant fails today.

<Cards>
<Card title="DISA: Okta IDaaS STIG" icon="shield" href="https://www.stigviewer.com/stigs/okta_identity_as_a_service_idaas">The checklist Okta and DISA published in 2025. Read the high-severity findings first, then the session and lockout checks.</Card>
<Card title="Okta Security: STIG update for non-human identities" icon="shield" href="https://sec.okta.com/articles/2026/02/okta-STIG-hardening-nhi/">Okta's notes on the STIG revision. Read the API token and service app sections, as those are the credentials attackers reuse after a breach.</Card>
<Card title="Okta Help: HealthInsight tasks" icon="shield" href="https://help.okta.com/oie/en-us/Content/topics/security/healthinsight/healthinsight-security-task-recomendations.htm">The settings Okta audits under Security, HealthInsight, each rated for security and end-user impact. Start with the tasks that change sign-on policy.</Card>
<Card title="Okta Security: Protecting admin sessions" icon="shield" href="https://sec.okta.com/protectingadminsessions">Okta's own guide for admin accounts after the 2023 support breach. Read the admin session binding and protected actions sections.</Card>
<Card title="CISA: Phishing-resistant MFA" icon="shield" href="https://cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf">The 2022 fact sheet on FIDO and PKI authenticators. Read the section on which accounts to move first.</Card>
</Cards>

Settings the table above doesn't cover:

- Set "Maximum app session idle time" to 15 minutes on the Okta Admin Console app's Sign On tab, as [STIG finding V-273187](https://www.stigviewer.com/stigs/okta_identity_as_a_service_idaas/2025-11-19/finding/V-273187) requires. A stolen admin cookie is then useful for a shorter window.
- Lock accounts after three failed sign-ins in 15 minutes in the password policy, per the [Okta IDaaS STIG checks](https://cyber.trackr.live/stig/Okta_Identity_as_a_Service_%28IDaaS%29/1/1). Each lock writes \`user.account.lock\`, which gives a spray rule a second signal.
- Turn on admin email notifications for protected actions under Settings, Account, so a second admin hears about a super admin grant. The [protected actions help page](https://help.okta.com/en-us/Content/Topics/security/admin-console-protected-actions.htm) lists which changes count.
- Enable number matching for Okta Verify push for users who can't move to FastPass or FIDO2 yet. CISA treats it as the interim step in its [number matching guidance](https://cisa.gov/news-events/alerts/2022/10/31/cisa-releases-guidance-phishing-resistant-and-numbers-matching).
- If you license Identity Threat Protection, set an entity risk policy that ends sessions in Universal Logout apps when a user's risk turns high. The [ITP overview](https://help.okta.com/oie/en-us/Content/topics/itp/overview.htm) links the policy and Universal Logout setup pages.

## Common rule failures

SigmaHQ splits policy changes into two rules, one for policies and one for policy rules. Both list \`update\` and \`delete\`. The rule below combines them as they ship.

\`\`\`sigma live exercise focus="6-11"
title: Okta policy or policy rule modified or deleted
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - policy.lifecycle.update
      - policy.lifecycle.delete
      - policy.rule.update
      - policy.rule.delete
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker turns off the MFA rule in the admin console policy", "eventType": "policy.rule.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker deactivates the whole global session policy", "eventType": "policy.lifecycle.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An admin edits a policy rule by hand", "eventType": "policy.rule.update", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice signs in", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "198.51.100.42"}, "outcome": {"result": "SUCCESS"}}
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
      actor.alternateId: okta.actor.alternate_id
      outcome.result: okta.outcome.result
      client.ipAddress: source.ip
      transaction.detail.requestApiTokenId: okta.transaction.detail.request_api_token_id
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
\`\`\`

Before reading on, try to make the two attacker events alert. Okta logs turning a policy off as its own event type, \`deactivate\`, separate from \`update\` and \`delete\`.

## How to fix it

> [!SUCCESS]- Show the answer
> Add the two \`deactivate\` types. The fixed rule also catches every manual change, and your Terraform or Okta Workflows automation will make the most noise. Exclude it in a [filter file](/docs/filtering) by account and API token, so a person who signs in to the console as the automation account still alerts.

\`\`\`sigma live focus="7-14"
title: Okta policy or policy rule weakened
id: 854a77ed-ae14-4a92-a01a-da08de407e08
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - policy.lifecycle.update
      - policy.lifecycle.deactivate
      - policy.lifecycle.delete
      - policy.rule.update
      - policy.rule.deactivate
      - policy.rule.delete
  condition: selection
level: medium
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker turns off the MFA rule in the admin console policy", "eventType": "policy.rule.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker deactivates the whole global session policy", "eventType": "policy.lifecycle.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Terraform updates a policy rule with its API token", "eventType": "policy.rule.update", "actor": {"alternateId": "svc-terraform@example.com"}, "client": {"ipAddress": "198.51.100.7"}, "outcome": {"result": "SUCCESS"}, "transaction": {"detail": {"requestApiTokenId": "00T1a2b3c4d5e6f7g8h9"}}},
  {"_expect": true, "_note": "Someone signs in to the console as the Terraform account and deletes a rule", "eventType": "policy.rule.delete", "actor": {"alternateId": "svc-terraform@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice signs in", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "198.51.100.42"}, "outcome": {"result": "SUCCESS"}}
]
\`\`\`
\`\`\`yaml filter focus="8-11"
title: Policy changes made by Terraform
logsource:
  product: okta
  service: okta
filter:
  rules:
    - 854a77ed-ae14-4a92-a01a-da08de407e08 # Okta policy or policy rule weakened
  terraform:
    actor.alternateId: svc-terraform@example.com
    transaction.detail.requestApiTokenId: 00T1a2b3c4d5e6f7g8h9
  condition: not terraform
\`\`\`

Your log pipeline needs the same treatment. An attacker with super admin rights can stop the log stream before doing anything else, and Okta's help pages say Okta deactivates a stream itself when deliveries keep failing. Either way, you want a page.

\`\`\`sigma live focus="7-12"
title: Okta log stream or event hook stopped
id: 99987945-a097-4ef0-96e2-50cbe12ac1b3
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - system.log_stream.lifecycle.deactivate
      - system.log_stream.lifecycle.delete
      - event_hook.deactivated
      - event_hook.deleted
  condition: selection
level: high
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An attacker deletes the EventBridge log stream", "eventType": "system.log_stream.lifecycle.delete", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An admin turns off the event hook that feeds the SOAR", "eventType": "event_hook.deactivated", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin creates a new log stream", "eventType": "system.log_stream.lifecycle.create", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}}
]
\`\`\`

This rule only fires while some other path still delivers the event. Run it over the API polling copy, and pair it with a [silent source alert](/docs/deeper/silent-hosts) that fires when no Okta events arrive for 30 minutes.

## Hunting tips

| Hunt | Search |
| --- | --- |
| A new identity provider | \`system.idp.lifecycle.create\` rarely fires outside a project. Okta's cross-tenant advisory suggests \`eventType sw "system.idp.lifecycle"\` to catch updates and deletions too |
| One admin session, two networks | Group admin activity by \`authenticationContext.externalSessionId\` and count distinct \`securityContext.asNumber\` values. More than one points to a replayed token, even with session binding on |
| Revoking the other admins | Okta's customer detections repository has a correlation rule for one actor revoking three or more admins in six hours, a way to lock out responders |
| API tokens doing admin work | Admin event types where \`transaction.detail.requestApiTokenId\` is set, compared against the token IDs of the integrations you know. A token created during an incident will stand out |
| Passwords typed into the username box | SigmaHQ's \`okta_password_in_alternateid_field\` rule finds failed sign-ins whose \`actor.alternateId\` doesn't look like a username, which is often a password. Restrict who can read those events in your SIEM |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Okta Policy Rule Modified or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_policy_rule_modified_or_deleted.yml) | SigmaHQ/sigma | \`policy.rule.update\` and \`.delete\`, without \`.deactivate\` |
| [Okta Policy Modified or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_policy_modified_or_deleted.yml) | SigmaHQ/sigma | \`policy.lifecycle.update\` and \`.delete\`, without \`.deactivate\` |
| [Okta Identity Provider Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_identity_provider_created.yml) | SigmaHQ/sigma | Inbound federation added, as in the cross-tenant impersonation attacks |
| [Okta Admin Role Assigned to an User or Group](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_admin_role_assigned_to_user_or_group.yml) | SigmaHQ/sigma | Standard admin roles granted to a user or group |
| [Okta Admin Role Assignment Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_admin_role_assignment_created.yml) | SigmaHQ/sigma | Custom role bindings through \`iam.resourceset.bindings.add\`, which the rule above misses |
| [Okta Network Zone Deactivated or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_network_zone_deactivated_or_deleted.yml) | SigmaHQ/sigma | Zones that block anonymisers turned off, without \`zone.update\` |
| [Okta API Token Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_api_token_created.yml) | SigmaHQ/sigma | New unscoped API tokens |
| [Multiple Administrator Privileges Revoked by One Actor](https://github.com/okta/customer-detections/blob/master/sigma/detections/multiple_admin_privileges_revoked.yml) | okta/customer-detections | Correlation on three or more admins revoked by one actor in six hours |

## References

- [Okta: System Log query guide](https://github.com/okta/okta-developer-docs/blob/master/packages/@okta/vuepress-site/docs/reference/system-log-query/index.md)
- [Okta: Event types catalog (CSV)](https://github.com/okta/okta-developer-docs/blob/master/packages/@okta/vuepress-site/.vuepress/public/docs/okta-event-types.csv)
- [Okta: Event hooks](https://github.com/okta/okta-developer-docs/blob/master/packages/@okta/vuepress-site/docs/concepts/event-hooks/index.md)
- [Okta Help: Log streaming](https://help.okta.com/oie/en-us/content/topics/reports/log-streaming/about-log-streams.htm)
- [Okta Security: Cross-Tenant Impersonation, Prevention and Detection](https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection)
- [Okta Security: Unauthorized Access to Okta's Support Case Management System, Root Cause and Remediation](https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/)
- [Okta Security: Protecting Administrative Sessions in Okta](https://sec.okta.com/protectingadminsessions)
- [BeyondTrust: Okta support unit breach](https://beyondtrust.com/blog/entry/okta-support-unit-breach)
- [Obsidian Security: Behind the Breach, Cross-tenant Impersonation in Okta](https://www.obsidiansecurity.com/blog/behind-the-breach-cross-tenant-impersonation-in-okta)
- [ASD Blueprint: Multi-factor authentication](https://blueprint.asd.gov.au/security-and-governance/essential-eight/multi-factor-authentication/)
- [Elastic: Okta integration ingest pipeline](https://github.com/elastic/integrations/blob/main/packages/okta/data_stream/system/elasticsearch/ingest_pipeline/default.yml)
- [Elastic: Attempt to Deactivate an Okta Policy](https://github.com/elastic/detection-rules/blob/main/rules/integrations/okta/defense_evasion_okta_attempt_to_deactivate_okta_policy.toml)
- [SigmaHQ: Okta rules](https://github.com/SigmaHQ/sigma/tree/master/rules/identity/okta)
`;export{e as default};
//# sourceMappingURL=okta-BJRIk2-5.js.map