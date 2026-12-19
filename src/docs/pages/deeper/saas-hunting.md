---
icon: shield
title: Okta System Log hunts
description: Convert SigmaHQ's Okta rules for Splunk, Elastic and Loki, and run the identity hunts that find token theft and new admins.
badges: ["T1556.006", "okta", "SaaS", "filters"]
attack: ["T1556.006"]
---

> [!TIP] Do this
> 1. Collect Okta's System Log as described in [API and webhook sources](/docs/sources#api-and-webhook-sources), and note which field names your collector keeps.
> 2. Convert SigmaHQ's rules under `rules/identity/okta` with `product: okta` and a pipeline for your collector.
> 3. Run the hunts below over 90 days before you schedule any of them.

Once your identity provider's logs arrive, they're where you'll see token theft, multi-factor authentication (MFA) resets and new admin roles. SigmaHQ ships rules for Okta's System Log under `rules/identity/okta`, and pySigma backends accept them with `product: okta`. The rule below is SigmaHQ's [MFA reset rule](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml), and [MFA push fatigue](/docs/deeper/mfa-fatigue) shows the push bombing that often comes before it.

## Resetting a user's MFA

```sigma live targets="splunk,esql,loki@loki_okta_system_log" focus="5-9"
title: Okta MFA reset or deactivated
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.mfa.factor.deactivate
      - user.mfa.factor.reset_all
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "The helpdesk account removes a user's MFA factor", "eventType": "user.mfa.factor.deactivate", "actor": {"alternateId": "helpdesk@example.com"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice starts a normal sign-in session", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
]
```
```yaml pipeline target="splunk" focus="7"
name: Okta in Splunk
priority: 100
transformations:
  - id: okta_sourcetype
    type: add_condition
    conditions:
      sourcetype: OktaIM2:log
```
```yaml pipeline target="esql" focus="7,14"
name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
      actor.alternateId: user.name
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \*'
    replacement: 'from logs-okta.system-*'
```

Notice how the collection path decides the field names. Splunk keeps Okta's `eventType`, Elastic renames it to `event.action`, and the Loki tab uses the built-in `loki_okta_system_log` [pipeline](/docs/loki), which expects each event under an `event` key and prefixes every field with `event_`.

## First hunts in the System Log

If you're new to the Okta System Log, these are the hunts to run first. Each one is a SigmaHQ rule.

| Hunt | `eventType` |
| --- | --- |
| New API token | `system.api_token.create` |
| New identity provider, a common persistence trick | `system.idp.lifecycle.create` |
| Admin role granted | `user.account.privilege.grant`, `group.privilege.grant` |
| Sign-in through an anonymising proxy | `user.session.start` with `securityContext.isProxy: 'true'` |

Run them over 90 days before you schedule them. Most hits will be your own admins, and that list of accounts becomes the [filter](/docs/pipelines/filters#filters-for-exclusions) you ship alongside the rules.

## References

- [SigmaHQ: Okta MFA Reset or Deactivated](https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml)
- [SigmaHQ: Okta rules](https://github.com/SigmaHQ/sigma/tree/master/rules/identity/okta)
- [Okta: System Log event types](https://developer.okta.com/docs/reference/api/event-types/)
