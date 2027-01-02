---
icon: okta
title: Okta
description: Collect the Okta System Log without gaps, map its fields for Sigma, and alert when someone weakens the policies that protect your tenant.
badges: ["okta", "System Log", "filters"]
---

> [!TIP] Page summary
> - Poll the System Log API with your SIEM's Okta integration, and add Log Streaming only if you need alerts within seconds. Okta returns 90 days of history, so ship it to your SIEM and keep it there.
> - Alert on every policy, policy rule, network zone, identity provider and admin role change. SigmaHQ's policy rules miss `deactivate`, so use the fixed rule below.
> - Alert when your log stream or event hook stops. Someone with admin rights could switch it off to hide what they do next.

If someone takes over an Okta admin account, they can gain access to the SaaS apps that rely on it. In the System Log, the changes they make can look like routine administration.

In August 2023, Okta warned that attackers had persuaded help desks to reset MFA for super administrators. They then added a second identity provider and signed in as other users. Two months later, an attacker took HAR files from Okta's support system and replayed the session tokens they contained against customer tenants. Both incidents left traces in the System Log.

> [!FIELD] Okta Security, 2023
> The support system attacker reached files linked to 134 customers and hijacked the sessions of 5 with session tokens from those files. Okta's root cause analysis dates the access from 28 September to 17 October 2023.

## Collecting the System Log

As you compare the three ways to collect Okta events, check how each can lose events.

| Path | Delay | Failure mode |
| --- | --- | --- |
| System Log API polling (`/api/v1/logs`) | One polling interval | Falls behind under rate limits, then catches up from its cursor |
| Log Streaming to Amazon EventBridge or Splunk Cloud | Seconds | Okta makes [two delivery attempts](https://help.okta.com/en-us/content/topics/reports/log-streaming/about-log-streams.htm), then deactivates the stream until an admin turns it back on. It can't replay the gap, so alert on `system.log_stream.lifecycle.deactivate` from a second source |
| Event hooks | Seconds | One retry after a 3-second timeout, and only a subset of event types |

Use polling to keep a reliable copy of the System Log. Okta defines a polling request as one that omits `until` and sets `sortOrder=ASCENDING`. That gives you events in the order Okta committed them.

To continue where the last request left off, follow the `next` link in the response. Moving the time window yourself with `since` and `until` can skip events or give you the same ones twice.

<Cards>
<Card href="/docs/coverage/telemetry#api-and-webhook-sources" title="API and webhook sources">Cursors, checkpoints and 429s when you poll an API.</Card>
<Card href="/docs/time#late-events" title="Late events">Set the rule's look-back past the delay.</Card>
</Cards>

Give the collector its own API token. Clients calling the same endpoint in your organisation can share a rate limit, so when polling slows down you'll want to know which integration used up the quota. Look up the token in `transaction.detail.requestApiTokenId`.

Your SIEM's integration handles the polling. Splunk's add-on writes the sourcetype `OktaIM2:log`, Elastic's integration writes `logs-okta.system-*` and Microsoft Sentinel's content hub has an Okta Single Sign-On solution. To find out when you're approaching a limit or have exceeded it, alert on `system.org.rate_limit.warning` and `system.org.rate_limit.violation` in the System Log.

If someone reports an incident three months after it happened, a successful API request for the week in question might give you the impression that nothing happened when the evidence has already expired. Okta keeps 90 days. A query can reach back further and still succeed, returning only events inside that window. Once the `since` value is more than 180 days old, the request fails.

Keep at least a year of Okta events in your SIEM so you have somewhere to look on day 91.

## System Log event triggers

| Property | Detail |
| --- | --- |
| Written when | A user signs in or verifies a factor, Okta evaluates a sign-on policy, or an admin or API token changes the org |
| Not written when | A user reuses an active Identity Engine session without another factor check, for `user.authentication.verify` |
| Setting | `security.threat.detected` depends on ThreatInsight, in its log mode or its log and enforce mode |

`user.session.start` records an attempt. Check the policy decision in `policy.evaluate_sign_on` and confirm access in the application log. `FAILURE` includes requests a policy blocked before Okta checked any credentials, and `SUCCESS` can come before another factor prompt or a later denial.

The values of `outcome.result` depend on the event. `policy.evaluate_sign_on` uses `ALLOW`, `CHALLENGE` and `DENY`, so a rule on `FAILURE` misses a policy denial. `user.authentication.sso` is `SUCCESS` every time, even if the app then rejects the user. A denied push is `user.mfa.okta_verify.deny_push` in Classic Engine, and `user.authentication.auth_via_mfa` with reason `INVALID_CREDENTIALS` in Identity Engine.

<RulesReading source="okta//okta" />

## Fields and the Sigma logsource

Elastic renames Okta's fields, so you'll need a [pipeline](/docs/data-quality/field-mapping) there, while Splunk keeps the dotted paths into Okta's JSON that Sigma uses. Sigma's Okta rules use `product: okta` and `service: okta`.

| Okta field | Elastic field | Use it for |
| --- | --- | --- |
| `eventType` | `event.action` | The action, such as `policy.rule.deactivate` |
| `actor.alternateId` | `okta.actor.alternate_id` | The user or app that did it |
| `outcome.result` | `okta.outcome.result` | `SUCCESS`, `FAILURE`, `DENY` and others |
| `client.ipAddress`, `client.userAgent.rawUserAgent` | `okta.client.ip` (copied to `source.ip`), `okta.client.user_agent.raw_user_agent` | Where it came from |
| `securityContext.asNumber`, `securityContext.isProxy` | `okta.security_context.as.number`, `okta.security_context.is_proxy` | The network's AS number, and whether it was an anonymising proxy |
| `authenticationContext.externalSessionId` | `okta.authentication_context.external_session_id` | Tying every action to one session |
| `debugContext.debugData` | `okta.debug_context.debug_data` | Request URI, risk and behaviour scores |
| `target` | `okta.target` | An array of the objects changed, so filter on it with care |
| `transaction.detail.requestApiTokenId` | `okta.transaction.detail.request_api_token_id` | The API token behind an automated change |

<Cards>
<Card href="/docs/deeper/saas-hunting">A pipeline for each SIEM.</Card>
</Cards>

One search on `authenticationContext.externalSessionId` returns each action a hijacked admin session took, as they all carry the same value. It's the field you'll want first in an incident.

## Hardening the tenant

Each control you turn on in Okta writes its own event when it blocks something, and another when an admin turns it off. The order to do them in, the exact settings and those events have their own page.

<Cards>
<Card href="/docs/sources/okta-hardening">Settings to turn on, and the events that show them working or weakened.</Card>
</Cards>

## Common rule failures

SigmaHQ splits policy changes into two rules, one for policies and one for policy rules. Both list `update` and `delete`. The rule below combines them as they ship.

```sigma live exercise focus="6-11"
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
```
```json events
[
  {"_expect": true, "_note": "An attacker turns off the MFA rule in the admin console policy", "eventType": "policy.rule.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker deactivates the whole global session policy", "eventType": "policy.lifecycle.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An admin edits a policy rule by hand", "eventType": "policy.rule.update", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice signs in", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "198.51.100.42"}, "outcome": {"result": "SUCCESS"}}
]
```
```yaml pipeline target="esql"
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
    pattern: '^from \*'
    replacement: 'from logs-okta.system-*'
```

Before reading on, try to make the two attacker events alert. Okta logs turning a policy off as its own event type, `deactivate`, separate from `update` and `delete`.

## How to fix it

> [!SUCCESS]- Show the answer
> Add the two `deactivate` types. The fixed rule also catches every manual change, and your Terraform or Okta Workflows automation will make the most noise. Exclude it in a [filter file](/docs/filtering) by account and API token, so a person who signs in to the console as the automation account still alerts.

```sigma live focus="7-14"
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
```
```json events
[
  {"_expect": true, "_note": "An attacker turns off the MFA rule in the admin console policy", "eventType": "policy.rule.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker deactivates the whole global session policy", "eventType": "policy.lifecycle.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Terraform updates a policy rule with its API token", "eventType": "policy.rule.update", "actor": {"alternateId": "svc-terraform@example.com"}, "client": {"ipAddress": "198.51.100.7"}, "outcome": {"result": "SUCCESS"}, "transaction": {"detail": {"requestApiTokenId": "00T1a2b3c4d5e6f7g8h9"}}},
  {"_expect": true, "_note": "Someone signs in to the console as the Terraform account and deletes a rule", "eventType": "policy.rule.delete", "actor": {"alternateId": "svc-terraform@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice signs in", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "198.51.100.42"}, "outcome": {"result": "SUCCESS"}}
]
```
```yaml filter focus="8-11"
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
```

An attacker with super admin rights can stop the log stream before doing anything else, so you want a page when it stops. Okta's help pages say Okta also deactivates a stream itself when deliveries keep failing.

```sigma live focus="7-12"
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
```
```json events
[
  {"_expect": true, "_note": "An attacker deletes the EventBridge log stream", "eventType": "system.log_stream.lifecycle.delete", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An admin turns off the event hook that feeds the SOAR", "eventType": "event_hook.deactivated", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin creates a new log stream", "eventType": "system.log_stream.lifecycle.create", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}}
]
```

Run the log stream rule over the API polling copy, as it only fires while some other path still delivers the event. Pair it with a [silent source alert](/docs/deeper/silent-hosts) that fires when no Okta events arrive for 30 minutes.

## Hunting tips

| Hunt | Search |
| --- | --- |
| A new identity provider | `system.idp.lifecycle.create` rarely fires outside a project. Okta's cross-tenant advisory suggests `eventType sw "system.idp.lifecycle"` to catch updates and deletions too |
| One admin session, two networks | Group admin activity by `authenticationContext.externalSessionId` and count distinct `securityContext.asNumber` values. More than one points to a replayed token, even with session binding on |
| Revoking the other admins | Okta's customer detections repository has a correlation rule for one actor revoking three or more admins in six hours, a way to lock out responders |
| API tokens doing admin work | Admin event types where `transaction.detail.requestApiTokenId` is set, compared against the token IDs of the integrations you know. A token created during an incident will stand out |
| Passwords typed into the username box | SigmaHQ's `okta_password_in_alternateid_field` rule finds failed sign-ins whose `actor.alternateId` doesn't look like a username, which is often a password. Restrict who can read those events in your SIEM |

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [Okta Policy Rule Modified or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_policy_rule_modified_or_deleted.yml) | SigmaHQ/sigma | `policy.rule.update` and `.delete`, without `.deactivate` |
| [Okta Policy Modified or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_policy_modified_or_deleted.yml) | SigmaHQ/sigma | `policy.lifecycle.update` and `.delete`, without `.deactivate` |
| [Okta Identity Provider Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_identity_provider_created.yml) | SigmaHQ/sigma | Inbound federation added, as in the cross-tenant impersonation attacks |
| [Okta Admin Role Assigned to an User or Group](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_admin_role_assigned_to_user_or_group.yml) | SigmaHQ/sigma | Standard admin roles granted to a user or group |
| [Okta Admin Role Assignment Created](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_admin_role_assignment_created.yml) | SigmaHQ/sigma | Custom role bindings through `iam.resourceset.bindings.add`, which the rule above misses |
| [Okta Network Zone Deactivated or Deleted](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_network_zone_deactivated_or_deleted.yml) | SigmaHQ/sigma | Zones that block anonymisers turned off, without `zone.update` |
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
